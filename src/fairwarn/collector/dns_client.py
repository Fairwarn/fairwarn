from time import monotonic

import dns.exception
import dns.resolver

from fairwarn.config import DNS_TIMEOUT_SECONDS
from fairwarn.models import DnsRecords


def query_dns(
    host: str, apex_domain: str | None, timeout: float = DNS_TIMEOUT_SECONDS
) -> DnsRecords:
    deadline = monotonic() + timeout
    errors: list[tuple[str, str]] = []
    try:
        resolver = dns.resolver.Resolver()
    except (dns.exception.DNSException, OSError) as exc:
        keys = ["a", "aaaa", "mx", "txt", "caa"]
        if apex_domain is not None:
            keys.extend(("apex_txt", "dmarc_txt"))
        return DnsRecords((), (), (), (), (), (), (), tuple((key, str(exc)) for key in keys))

    def query(name: str, kind: str, key: str) -> tuple[str, ...]:
        remaining = deadline - monotonic()
        if remaining <= 0:
            errors.append((key, "timeout"))
            return ()
        try:
            answers = resolver.resolve(name, kind, lifetime=remaining, search=False)
            if kind == "TXT":
                return tuple(
                    b"".join(record.strings).decode("utf-8", "replace") for record in answers
                )
            return tuple(record.to_text() for record in answers)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return ()
        except dns.exception.Timeout:
            errors.append((key, "timeout"))
        except dns.resolver.NoNameservers as exc:
            message = "SERVFAIL" if "SERVFAIL" in str(exc) else str(exc)
            errors.append((key, message))
        except (dns.exception.DNSException, OSError) as exc:
            errors.append((key, str(exc)))
        return ()

    a = query(host, "A", "a")
    aaaa = query(host, "AAAA", "aaaa")
    mx = query(host, "MX", "mx")
    txt = query(host, "TXT", "txt")
    caa = query(host, "CAA", "caa")
    apex_txt: tuple[str, ...] = ()
    dmarc_txt: tuple[str, ...] = ()
    if apex_domain == host:
        apex_txt = txt
        errors.extend([("apex_txt", message) for key, message in errors if key == "txt"])
    elif apex_domain is not None:
        apex_txt = query(apex_domain, "TXT", "apex_txt")
    if apex_domain is not None:
        dmarc_txt = query(f"_dmarc.{apex_domain}", "TXT", "dmarc_txt")
    return DnsRecords(a, aaaa, mx, txt, apex_txt, caa, dmarc_txt, tuple(errors))
