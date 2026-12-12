from dataclasses import dataclass, field

import dns.rdatatype
import dns.reversename

from domainscope.exceptions import InvalidIpError, DnsError, DnsNxDomainError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.resolver import DnsResolver
from domainscope.helpers.target import Target, IPTarget


@dataclass
class PtrResult:
    """The reverse DNS names of one IP (empty when it has none)."""
    target: IPTarget
    names: tuple[str, ...] = ()
    findings: list[Finding] = field(default_factory=list)
    error: DnsError | None = None


class PtrCheck:
    """Reverse DNS (PTR) lookup for an IPv4 or IPv6 address."""

    def __init__(self, target: Target | str, nameserver: str | None = None):
        if isinstance(target, str):
            target = Target.parse(target)
        if not isinstance(target, IPTarget):
            raise InvalidIpError(f"{target.host} is not an IP address; PTR records belong to IPs "
                                 "(for a domain's records use the dns command)")
        self.target = target
        self._resolver = DnsResolver(nameserver)  # None = the machine's own resolver

    def run(self) -> PtrResult:
        result = PtrResult(self.target)
        # 192.0.2.1 -> 1.2.0.192.in-addr.arpa. (IPv6 gets the nibble-reversed ip6.arpa name)
        reverse_name = dns.reversename.from_address(self.target.host)
        try:
            record_set = self._resolver.lookup(reverse_name, dns.rdatatype.PTR)
        except DnsNxDomainError:
            record_set = None  # no reverse zone entry: the same as "no PTR"
        except DnsError as e:
            result.error = e
            result.findings.append(Finding(Severity.WARNING, "PTR_LOOKUP_FAILED",
                                           f"The reverse DNS lookup failed: {e}"))
            return result

        if record_set is None:
            result.findings.append(Finding(
                Severity.INFO, "PTR_MISSING",
                f"{self.target.host} has no reverse DNS (PTR) record. This only matters if "
                "the IP sends mail: many mail servers reject mail from IPs without one."))
        else:
            result.names = record_set.values
        return result
