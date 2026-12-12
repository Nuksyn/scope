import logging
from dataclasses import dataclass
from ipaddress import ip_address

import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver

from domainscope.exceptions import (
    DnsError,
    DnsNxDomainError,
    DnsTimeoutError,
    DnsNoNameserversError,
    InvalidIpError,
)

TIMEOUT_SECONDS = 5.0
# Well-known public resolvers (name -> IP); "Local" (None) is the machine's own. Used by
# --propagation (all of them) and --resolver (one, by name or IP).
PUBLIC_RESOLVERS = {"Local": None, "Google": "8.8.8.8", "Cloudflare": "1.1.1.1",
                    "Quad9": "9.9.9.9", "OpenDNS": "208.67.222.222"}


def nameserver_for(choice: str) -> str | None:
    """--resolver / the `resolver` setting -> the IP to ask; "" (or "local") = the machine's own resolver."""
    by_name = {name.lower(): ip for name, ip in PUBLIC_RESOLVERS.items()}
    if not choice or choice.lower() in by_name:
        return by_name.get(choice.lower())
    try:
        return str(ip_address(choice))
    except ValueError:
        names = ", ".join(name for name in by_name if name != "local")
        raise InvalidIpError(f"resolver {choice!r} is not an IP address or one of: {names}") from None

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RecordSet:
    """Every record of one type for a name, e.g. all its A records."""
    rtype: str
    ttl: int
    values: tuple[str, ...]


class DnsResolver:
    """Asks the machine's own resolvers; turns dnspython errors into ours (and logs them)."""

    def __init__(self, nameserver: str | None = None):
        """nameserver: ask this resolver IP instead of the machine's own (e.g. 8.8.8.8)."""
        self._resolver = dns.resolver.Resolver(configure=nameserver is None)
        if nameserver:
            self._resolver.nameservers = [nameserver]
        self._resolver.lifetime = TIMEOUT_SECONDS

    def lookup(self, name: str | dns.name.Name, rdtype: dns.rdatatype.RdataType,
               missing_ok: bool = False) -> RecordSet | None:
        """Query one type; None if the name exists but has no records of it.
        missing_ok: a name that doesn't exist (NXDOMAIN) is also just None, and isn't logged
        (for probing names that usually don't exist, e.g. DKIM selectors or _dmarc)."""
        rtype = dns.rdatatype.to_text(rdtype)
        try:
            answer = self._resolver.resolve(name, rdtype)
        except dns.resolver.NoAnswer:
            return None
        except dns.exception.DNSException as e:
            if missing_ok and isinstance(e, dns.resolver.NXDOMAIN):
                return None  # an expected "no", not a failure: not logged
            error = self._translate(name, e)
            logger.error("%s %s lookup failed: %s", name, rtype, error, exc_info=e)
            raise error from e

        rrset = answer.rrset
        values = tuple(rdata.to_text() for rdata in rrset)  # dig-style text, e.g. "10 mx.example.com."
        return RecordSet(rtype, rrset.ttl, values)

    @staticmethod
    def _translate(name: str | dns.name.Name, e: dns.exception.DNSException) -> DnsError:
        """Map a dnspython exception to the matching project exception."""
        if isinstance(e, dns.resolver.NXDOMAIN):
            return DnsNxDomainError(f"{name} does not exist in DNS (NXDOMAIN)")
        if isinstance(e, dns.exception.Timeout):
            return DnsTimeoutError(f"no resolver answered within {TIMEOUT_SECONDS:g}s")
        if isinstance(e, dns.resolver.NoNameservers):
            return DnsNoNameserversError("every resolver failed (SERVFAIL or refused)")
        return DnsError(f"lookup failed: {e}")
