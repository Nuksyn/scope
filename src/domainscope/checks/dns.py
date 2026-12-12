from dataclasses import dataclass, field

import dns.exception
import dns.rdatatype
import dns.resolver

from domainscope.exceptions import (
    InvalidDomainError,
    InvalidRecordTypeError,
    DnsError,
    DnsNxDomainError,
    DnsTimeoutError,
    DnsNoNameserversError,
)
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.target import Target, DomainTarget

DEFAULT_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "DS", "CAA")
TIMEOUT_SECONDS = 5.0


@dataclass(frozen=True)
class RecordSet:
    """Every record of one type for a name, e.g. all its A records."""
    rtype: str
    ttl: int
    values: tuple[str, ...]


@dataclass
class DnsResult:
    """What DnsCheck.run() found. Types with no records are simply absent."""
    target: DomainTarget
    records: list[RecordSet] = field(default_factory=list)
    failed: dict[str, DnsError] = field(default_factory=dict)  # rtype -> why it failed
    findings: list[Finding] = field(default_factory=list)
    error: DnsError | None = None  # set when the whole lookup is pointless (NXDOMAIN)


class DnsCheck:
    """Looks up DNS records for one domain, any record type."""

    def __init__(self, target: Target | str):
        if isinstance(target, str):
            target = Target.parse(target)
        if not isinstance(target, DomainTarget):
            raise InvalidDomainError(f"{target.host} is an IP address; DNS records belong "
                                     "to domain names (for reverse DNS use the ptr command)")
        self.target = target
        self._resolver = dns.resolver.Resolver()  # the machine's own resolvers
        self._resolver.lifetime = TIMEOUT_SECONDS

    def run(self, types: tuple[str, ...] = DEFAULT_TYPES) -> DnsResult:
        """Query each record type; one failed type never stops the others."""
        rdtypes = [self._to_rdtype(rtype) for rtype in types]  # bad input fails before any query
        result = DnsResult(self.target)
        for rdtype in rdtypes:
            rtype = dns.rdatatype.to_text(rdtype)
            try:
                record_set = self._lookup(rdtype)
            except DnsNxDomainError as e:
                # The name doesn't exist, so every other type would say the same.
                result.error = e
                result.findings.append(self._nxdomain_finding())
                break
            except DnsError as e:
                result.failed[rtype] = e
                continue
            if record_set is not None:
                result.records.append(record_set)

        if result.failed:
            result.findings.append(self._failed_finding(result.failed))
        return result

    @staticmethod
    def _to_rdtype(rtype: str) -> dns.rdatatype.RdataType:
        """Turn 'mx' into RdataType.MX; raise on unknown or query-only types (ANY, AXFR)."""
        try:
            rdtype = dns.rdatatype.from_text(rtype.strip().upper())
        except dns.rdatatype.UnknownRdatatype as e:
            raise InvalidRecordTypeError(f"{rtype!r} is not a DNS record type") from e
        if dns.rdatatype.is_metatype(rdtype):
            raise InvalidRecordTypeError(f"{rtype!r} is a query type, not a record type")
        return rdtype

    def _lookup(self, rdtype: dns.rdatatype.RdataType) -> RecordSet | None:
        """Query one type; None if the name exists but has no records of it."""
        name = self.target.name
        try:
            answer = self._resolver.resolve(name, rdtype)
        except dns.resolver.NoAnswer:
            return None
        except dns.resolver.NXDOMAIN as e:
            raise DnsNxDomainError(f"{name} does not exist in DNS (NXDOMAIN)") from e
        except dns.exception.Timeout as e:
            raise DnsTimeoutError(f"no resolver answered within {TIMEOUT_SECONDS:g}s") from e
        except dns.resolver.NoNameservers as e:
            raise DnsNoNameserversError("every resolver failed (SERVFAIL or refused)") from e

        rrset = answer.rrset
        values = tuple(rdata.to_text() for rdata in rrset)  # dig-style text, e.g. "10 mx.example.com."
        return RecordSet(dns.rdatatype.to_text(rdtype), rrset.ttl, values)

    def _nxdomain_finding(self) -> Finding:
        return Finding(
            Severity.CRITICAL, "DNS_NXDOMAIN",
            f"{self.target.name} does not exist in DNS. This does not prove the domain is "
            "unregistered: it may be registered but on hold, expired or without "
            "nameservers. Check whois.")

    @staticmethod
    def _failed_finding(failed: dict[str, DnsError]) -> Finding:
        details = ", ".join(f"{rtype} ({error})" for rtype, error in failed.items())
        return Finding(Severity.WARNING, "DNS_LOOKUP_FAILED",
                       f"Some lookups failed, so their records are unknown: {details}")
