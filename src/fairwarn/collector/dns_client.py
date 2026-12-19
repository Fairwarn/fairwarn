from collections.abc import Callable
from time import monotonic

import dns.exception
import dns.flags
import dns.name
import dns.resolver

from fairwarn.collector.net_guard import registrable_domain
from fairwarn.config import DNS_TIMEOUT_SECONDS
from fairwarn.models import DnsAnswerState, DnsRecords


def query_dns(
    host: str,
    apex_domain: str | None,
    timeout: float = DNS_TIMEOUT_SECONDS,
    *,
    resolver_factory: Callable[[], dns.resolver.Resolver] | None = None,
    clock: Callable[[], float] = monotonic,
) -> DnsRecords:
    deadline = clock() + timeout
    factory = dns.resolver.Resolver if resolver_factory is None else resolver_factory
    errors: list[tuple[str, str]] = []
    dnskey_name = registrable_domain(host)

    def record_error(key: str, exc: Exception) -> None:
        message = str(exc)
        if isinstance(exc, dns.exception.Timeout):
            message = "timeout"
        elif isinstance(exc, dns.resolver.NoNameservers) and "SERVFAIL" in message:
            message = "SERVFAIL"
        errors.append((key, message))

    try:
        resolver = factory()
    except (dns.exception.DNSException, OSError) as exc:
        keys = ["a", "aaaa", "mx", "txt", "caa"]
        if apex_domain is not None:
            keys.extend(("apex_txt", "dmarc_txt"))
        if dnskey_name is not None:
            keys.append("dnskey")
        for key in keys:
            record_error(key, exc)
        key_state: DnsAnswerState | None = "error" if dnskey_name is not None else None
        return DnsRecords((), (), (), (), (), (), (), tuple(errors), "error", (), key_state)

    def query(name: str, kind: str, key: str) -> tuple[tuple[str, ...], DnsAnswerState]:
        try:
            if deadline <= clock():
                raise dns.exception.Timeout
            client = resolver
            if kind == "DNSKEY":
                client = factory()
                client.use_edns(edns=0, ednsflags=dns.flags.DO)
            remaining = deadline - clock()
            if remaining <= 0:
                raise dns.exception.Timeout
            answers = client.resolve(name, kind, lifetime=remaining, search=False)
            if kind == "DNSKEY" and answers.rrset:
                if answers.rrset.name != dns.name.from_text(name):
                    return (), "alias"
            if kind == "TXT":
                values = tuple(
                    b"".join(record.strings).decode("utf-8", "replace") for record in answers
                )
            else:
                values = tuple(record.to_text() for record in answers)
            return values, "answer" if values else "nodata"
        except dns.resolver.NXDOMAIN:
            return (), "nxdomain"
        except dns.resolver.NoAnswer:
            return (), "nodata"
        except (dns.exception.DNSException, OSError) as exc:
            record_error(key, exc)
            return (), "error"

    a, _ = query(host, "A", "a")
    aaaa, _ = query(host, "AAAA", "aaaa")
    mx, _ = query(host, "MX", "mx")
    txt, _ = query(host, "TXT", "txt")
    caa_names = [host]
    caa, caa_state = query(host, "CAA", "caa")
    while (
        caa_state in ("nodata", "nxdomain")
        and apex_domain is not None
        and caa_names[-1].endswith("." + apex_domain)
    ):
        parent = caa_names[-1].split(".", 1)[1]
        caa_names.append(parent)
        caa, caa_state = query(parent, "CAA", "caa")
    apex_txt: tuple[str, ...] = ()
    dmarc_txt: tuple[str, ...] = ()
    if apex_domain == host:
        apex_txt = txt
        errors.extend([("apex_txt", message) for key, message in errors if key == "txt"])
    elif apex_domain is not None:
        apex_txt, _ = query(apex_domain, "TXT", "apex_txt")
    if apex_domain is not None:
        dmarc_txt, _ = query(f"_dmarc.{apex_domain}", "TXT", "dmarc_txt")
    dnskey: tuple[str, ...] = ()
    dnskey_state: DnsAnswerState | None = None
    if dnskey_name is not None:
        dnskey, dnskey_state = query(f"{dnskey_name}.", "DNSKEY", "dnskey")
    return DnsRecords(
        a,
        aaaa,
        mx,
        txt,
        apex_txt,
        caa,
        dmarc_txt,
        tuple(errors),
        caa_state,
        dnskey,
        dnskey_state,
        tuple(caa_names),
        apex_domain,
    )
