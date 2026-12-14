from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import dns.rdatatype

from domainscope.exceptions import (
    InvalidDomainError,
    InvalidRecordTypeError,
    DnsError,
    DnsNxDomainError,
)
from domainscope.helpers.dnssec import DnssecChain, ZoneSecurity, BOGUS, INSECURE
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.resolver import DnsResolver, RecordSet, PUBLIC_RESOLVERS
from domainscope.helpers.target import Target, DomainTarget
from domainscope.helpers.trace import DnsTracer, TraceStep

DEFAULT_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "DS", "CAA")


@dataclass(frozen=True)
class ResolverAnswer:
    """What one resolver says for one record type."""
    resolver: str                      # e.g. "Google"
    rtype: str
    values: tuple[str, ...] = ()       # sorted, so the same records in another order still match
    nxdomain: bool = False
    error: str | None = None           # the lookup failed: not counted as a disagreement

    @property
    def summary(self) -> str:
        """What gets compared between resolvers."""
        if self.nxdomain:
            return "NXDOMAIN"
        return ", ".join(self.values) or "no records"


@dataclass
class DnsResult:
    """What DnsCheck.run() found. Types with no records are simply absent."""
    target: DomainTarget
    resolver: str | None = None  # --resolver: the IP asked (None = the machine's own)
    records: list[RecordSet] = field(default_factory=list)
    trace: tuple[TraceStep, ...] = ()  # --trace: every server asked, root first
    propagation: tuple[ResolverAnswer, ...] = ()  # --propagation: per type, per resolver
    dnssec: tuple[ZoneSecurity, ...] = ()  # --dnssec: the chain of trust, root first
    failed: dict[str, DnsError] = field(default_factory=dict)  # rtype -> why it failed
    findings: list[Finding] = field(default_factory=list)
    error: DnsError | None = None  # set when the whole lookup is pointless (NXDOMAIN)


class DnsCheck:
    """Looks up DNS records for one domain, any record type."""

    def __init__(self, target: Target | str, nameserver: str | None = None):
        """nameserver: ask this resolver IP instead of the machine's own (normal lookups only)."""
        if isinstance(target, str):
            target = Target.parse(target)
        if not isinstance(target, DomainTarget):
            raise InvalidDomainError(f"{target.host} is an IP address; DNS records belong "
                                     "to domain names (for reverse DNS use the ptr command)")
        self.target = target
        self.nameserver = nameserver
        self._resolver = DnsResolver(nameserver)

    def run(self, types: tuple[str, ...] = DEFAULT_TYPES, dnssec: bool = False) -> DnsResult:
        """Query each record type; one failed type never stops the others. dnssec: also check the chain of trust."""
        rdtypes = [self._to_rdtype(rtype) for rtype in types]  # bad input fails before any query
        result = DnsResult(self.target, resolver=self.nameserver)
        for rdtype in rdtypes:
            rtype = dns.rdatatype.to_text(rdtype)
            try:
                record_set = self._resolver.lookup(self.target.name, rdtype)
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
        if dnssec and result.error is None:  # a name that doesn't exist has no chain to check
            chain = self.dnssec()
            result.dnssec = chain.dnssec
            result.findings += chain.findings
        return result

    def trace(self, rtype: str = "A") -> DnsResult:
        """Resolve one type step by step from the root servers (like dig +trace)."""
        rdtype = self._to_rdtype(rtype)
        result = DnsResult(self.target)
        try:
            result.trace = tuple(DnsTracer(self._resolver).trace(self.target.name, rdtype))
        except DnsError as e:
            result.error = e
            result.findings.append(Finding(Severity.WARNING, "DNS_TRACE_FAILED", f"The trace stopped: {e}"))
            return result
        if result.trace[-1].rcode == "NXDOMAIN":
            result.findings.append(self._nxdomain_finding())
        return result

    def dnssec(self) -> DnsResult:
        """Check the DNSSEC chain of trust from the root down to this name's zone."""
        result = DnsResult(self.target)
        try:
            result.dnssec = tuple(DnssecChain(DnsTracer(self._resolver)).check(self.target.name))
        except DnsError as e:
            result.error = e
            result.findings.append(Finding(Severity.WARNING, "DNSSEC_CHECK_FAILED", f"The DNSSEC check stopped: {e}"))
            return result
        last = result.dnssec[-1]
        if last.status == BOGUS:
            result.findings.append(Finding(
                Severity.CRITICAL, "DNSSEC_BROKEN",
                f"DNSSEC is broken at {last.zone}: {last.problem}. Validating resolvers (Google, Cloudflare, "
                "Quad9 and most ISPs) answer SERVFAIL, so the domain looks down for most users. Fix the keys, "
                "or remove the DS record at the registrar."))
        elif last.status == INSECURE:
            result.findings.append(Finding(Severity.INFO, "DNSSEC_UNSIGNED",
                                           f"{last.zone} is not signed (no DS record at its parent zone)."))
        return result

    def propagation(self, types: tuple[str, ...] = ("A",)) -> DnsResult:
        """Ask several resolvers the same questions (in parallel) and flag where they disagree."""
        rdtypes = [self._to_rdtype(rtype) for rtype in types]
        questions = [(name, ip, rdtype) for rdtype in rdtypes for name, ip in PUBLIC_RESOLVERS.items()]
        with ThreadPoolExecutor(max_workers=len(PUBLIC_RESOLVERS)) as pool:
            answers = tuple(pool.map(lambda question: self._ask(*question), questions))
        result = DnsResult(self.target, propagation=answers)
        for rdtype in rdtypes:
            rtype = dns.rdatatype.to_text(rdtype)
            seen = {a.summary for a in answers if a.rtype == rtype and a.error is None}
            if len(seen) > 1:
                result.findings.append(Finding(
                    Severity.INFO, "DNS_RESOLVERS_DISAGREE",
                    f"Resolvers give different {rtype} answers. After a recent change this is propagation: "
                    "the old answer stays cached until its TTL runs out. Normal for CDNs and geo-DNS, "
                    "which answer differently per location."))
        return result

    def _ask(self, resolver: str, ip: str | None, rdtype: dns.rdatatype.RdataType) -> ResolverAnswer:
        rtype = dns.rdatatype.to_text(rdtype)
        try:
            record_set = DnsResolver(ip).lookup(self.target.name, rdtype)
        except DnsNxDomainError:
            return ResolverAnswer(resolver, rtype, nxdomain=True)
        except DnsError as e:
            return ResolverAnswer(resolver, rtype, error=str(e))
        return ResolverAnswer(resolver, rtype, tuple(sorted(record_set.values)) if record_set else ())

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
