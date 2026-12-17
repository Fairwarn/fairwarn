from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime
from time import monotonic
from typing import TYPE_CHECKING, Protocol

from fairwarn.collector.dns_client import query_dns
from fairwarn.collector.http_client import _fetch_passive_get, fetch_passive_get
from fairwarn.collector.net_guard import (
    _request_url,
    _resolve_with_timeout,
    _split_target,
    normalize_target_url,
)
from fairwarn.collector.tls_probe import _CERT_ERROR_PREFIX, inspect_tls
from fairwarn.config import (
    DNS_TIMEOUT_SECONDS,
    HTTP_TIMEOUT_SECONDS,
    MAX_BODY_BYTES,
    MAX_REDIRECT_HOPS,
    TOTAL_SCAN_TIMEOUT_SECONDS,
)
from fairwarn.errors import ScanDeadlineError, ScanNetworkError
from fairwarn.models import DnsRecords, HttpResult, PassiveSnapshot, TlsInfo

if TYPE_CHECKING:
    from fairwarn.collector.pacing import CollectionPacer

_BLOCKED_STATUSES = frozenset({403, 429, 503})
_HTTP_CERT_ERROR = re.compile(
    r"\[SSL: CERTIFICATE_VERIFY_FAILED\] certificate verify failed: "
    r"(.+?)(?: \(_ssl\.c:\d+\))?$"
)


class DnsResolver(Protocol):
    def __call__(self, host: str, apex_domain: str | None, timeout: float) -> DnsRecords: ...


class HttpFetcher(Protocol):
    def __call__(
        self, url: str, *, timeout: float, max_hops: int, max_bytes: int
    ) -> HttpResult: ...


class TlsInspector(Protocol):
    def __call__(self, host: str, *, validated_ip: str, port: int, timeout: float) -> TlsInfo: ...


def collect_snapshot(
    target: str,
    *,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    total_timeout: float = TOTAL_SCAN_TIMEOUT_SECONDS,
    dns_resolver: DnsResolver | None = None,
    http_fetcher: HttpFetcher | None = None,
    tls_inspector: TlsInspector | None = None,
    clock: Callable[[], float] = monotonic,
    pacer: CollectionPacer | None = None,
) -> PassiveSnapshot:
    deadline = clock() + total_timeout

    def remaining(limit: float = total_timeout) -> float:
        budget = deadline - clock()
        if budget <= 0:
            raise ScanDeadlineError("Scan deadline expired")
        return min(limit, budget)

    scanned_at = now()
    normalized_url, host, apex_domain = normalize_target_url(target)
    _, _, port = _split_target(normalized_url)
    try:
        validated_ip = _resolve_with_timeout(
            host, port, remaining(DNS_TIMEOUT_SECONDS), clock=clock, pacer=pacer
        )[0]
    except ScanNetworkError:
        remaining()
        raise

    dns_timeout = remaining(DNS_TIMEOUT_SECONDS)
    # Separate scans resolving the same name share the host lease and its
    # start interval; the per-scan record reads stay sequential inside it.
    if pacer is not None:
        with pacer.resolution(host, clock() + dns_timeout):
            dns = (dns_resolver or query_dns)(host, apex_domain, remaining(DNS_TIMEOUT_SECONDS))
    else:
        dns = (dns_resolver or query_dns)(host, apex_domain, remaining(DNS_TIMEOUT_SECONDS))
    if tls_inspector is None:
        tls = inspect_tls(
            host,
            validated_ip=validated_ip,
            port=port,
            timeout=remaining(HTTP_TIMEOUT_SECONDS),
            clock=clock,
            pacer=pacer,
        )
    else:
        tls = tls_inspector(
            host, validated_ip=validated_ip, port=port, timeout=remaining(HTTP_TIMEOUT_SECONDS)
        )
    https_timeout = remaining(HTTP_TIMEOUT_SECONDS)
    options = {"max_hops": MAX_REDIRECT_HOPS, "max_bytes": MAX_BODY_BYTES}
    if http_fetcher is None:
        https = _fetch_passive_get(
            normalized_url,
            timeout=https_timeout,
            initial_ip=validated_ip,
            clock=clock,
            pacer=pacer,
            **options,
        )
    else:
        https = http_fetcher(normalized_url, timeout=https_timeout, **options)
    parts, _, _ = _split_target(normalized_url)
    if parts.port == 443:
        parts = parts._replace(netloc=parts.netloc.removesuffix(":443"))
    probe_url = _request_url(parts._replace(scheme="http"), normalized_url)
    if http_fetcher is None:
        http = fetch_passive_get(
            probe_url,
            timeout=remaining(HTTP_TIMEOUT_SECONDS),
            clock=clock,
            pacer=pacer,
            **options,
        )
    else:
        http = http_fetcher(probe_url, timeout=remaining(HTTP_TIMEOUT_SECONDS), **options)
    remaining()

    observed_tls = tls.protocol is not None or (tls.error or "").startswith(_CERT_ERROR_PREFIX)
    if not https.hops and not http.hops and not observed_tls:
        codes = {https.failure_code, http.failure_code, tls.failure_code}
        code = codes.pop() if len(codes) == 1 and None not in codes else None
        raise ScanNetworkError(
            f"No response from {host}. HTTPS: {https.error}. HTTP: {http.error}. TLS: {tls.error}",
            failure_code=code,
        )

    warnings = []
    if apex_domain is None:
        warnings.append("No known public suffix. Apex SPF and DMARC records were not queried.")
    warnings.extend(f"DNS {key}: {message}" for key, message in dns.errors)
    certificate_reasons = set()
    if tls.error:
        warnings.append(f"TLS: {tls.error}")
        if tls.error.startswith(_CERT_ERROR_PREFIX):
            certificate_reasons.add(
                tls.verify_reason or tls.error.removeprefix(_CERT_ERROR_PREFIX).strip()
            )
    for label, result in (("HTTPS", https), ("HTTP probe", http)):
        if result.error:
            error = result.error
            if match := _HTTP_CERT_ERROR.fullmatch(error):
                reason = match[1]
                if reason not in certificate_reasons:
                    warnings.append(f"{label}: {_CERT_ERROR_PREFIX} {reason}")
                    certificate_reasons.add(reason)
            else:
                warnings.append(f"{label}: {error}")
        status = result.status_code
        if status in _BLOCKED_STATUSES:
            message = f"{label} returned HTTP {status} (likely WAF or bot block)."
            if label == "HTTP probe":
                message += " The redirect to HTTPS could not be assessed."
            if label == "HTTPS" or https.status_code is None:
                message += " Homepage header, cookie, and page checks were skipped."
            warnings.append(message)
        elif label == "HTTPS" and status is not None and status >= 400:
            warnings.append(
                f"HTTPS returned HTTP {status}. "
                "Homepage header, cookie, and page checks were skipped."
            )
        if result.body_truncated:
            warnings.append(f"{label}: response body truncated")
    return PassiveSnapshot(
        target,
        normalized_url,
        host,
        apex_domain,
        scanned_at,
        dns,
        https,
        http,
        tls,
        tuple(warnings),
    )
