"""Iterative DNS resolution from the root, like `dig +trace`: ask each zone's server and follow its referral."""
from dataclasses import dataclass
from time import perf_counter
import logging

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype

from domainscope.exceptions import DnsError, DnsTimeoutError
from domainscope.helpers.log import logged
from domainscope.helpers.resolver import DnsResolver

logger = logging.getLogger(__name__)

QUERY_TIMEOUT = 3.0   # per server; a trace asks several in a row
MAX_STEPS = 10        # root -> tld -> domain is 3; more means a referral loop
SERVERS_TRIED = 3     # per zone, before giving up on it

# IANA root hints (IPv4; the root servers' addresses almost never change).
ROOT_SERVERS = (
    ("a.root-servers.net.", "198.41.0.4"), ("b.root-servers.net.", "170.247.170.2"),
    ("c.root-servers.net.", "192.33.4.12"), ("d.root-servers.net.", "199.7.91.13"),
    ("e.root-servers.net.", "192.203.230.10"), ("f.root-servers.net.", "192.5.5.241"),
    ("g.root-servers.net.", "192.112.36.4"), ("h.root-servers.net.", "198.97.190.53"),
    ("i.root-servers.net.", "192.36.148.17"), ("j.root-servers.net.", "192.58.128.30"),
    ("k.root-servers.net.", "193.0.14.129"), ("l.root-servers.net.", "199.7.83.42"),
    ("m.root-servers.net.", "202.12.27.33"),
)


@dataclass(frozen=True)
class TraceStep:
    """One server asked during the trace, and what it answered."""
    zone: str                          # the zone this server serves, e.g. "." or "com."
    server: str                        # its name, e.g. "a.root-servers.net."
    ip: str
    rtt_ms: int
    rcode: str                         # NOERROR, NXDOMAIN, ...
    referral: str | None = None        # the zone it handed us to, e.g. "com."
    nameservers: tuple[str, ...] = ()  # that zone's nameservers
    answer: tuple[str, ...] = ()       # final records, dig-style ("A 192.0.2.1", "CNAME x.example.")


class DnsTracer:
    """Follows referrals from the root to the zone that answers. Nameservers without glue
    are looked up with the normal resolver (as dig +trace does)."""

    def __init__(self, resolver: DnsResolver | None = None):
        self._resolver = resolver or DnsResolver()

    def trace(self, name: str, rdtype: dns.rdatatype.RdataType) -> list[TraceStep]:
        qname = dns.name.from_text(name)
        zone, servers = ".", list(ROOT_SERVERS)
        steps = []
        for _ in range(MAX_STEPS):
            step, response = self._ask(qname, rdtype, zone, servers)
            steps.append(step)
            if step.referral is None:
                return steps  # an answer, NXDOMAIN, or "no such record": the trace is over
            zone, servers = step.referral, self._servers(response, step.nameservers)
        raise logged(DnsError(f"trace of {name} stopped after {MAX_STEPS} referrals (referral loop?)"))

    def _ask(self, qname, rdtype, zone: str, servers: list[tuple[str, str]]):
        """Ask the zone's servers in turn until one answers; returns (TraceStep, raw response)."""
        query = dns.message.make_query(qname, rdtype)
        query.flags &= ~dns.flags.RD  # iterative: we follow the referrals ourselves
        last_error = None
        for server, ip in servers[:SERVERS_TRIED]:
            start = perf_counter()
            try:
                response = dns.query.udp(query, ip, timeout=QUERY_TIMEOUT)
                if response.flags & dns.flags.TC:  # truncated: the full answer only fits over TCP
                    response = dns.query.tcp(query, ip, timeout=QUERY_TIMEOUT)
            except (dns.exception.DNSException, OSError) as e:
                last_error = e
                continue
            rtt_ms = round((perf_counter() - start) * 1000)
            return _step(zone, server, ip, rtt_ms, response), response
        tried = ", ".join(server for server, _ in servers[:SERVERS_TRIED])
        if isinstance(last_error, dns.exception.Timeout):
            raise logged(DnsTimeoutError(f"no nameserver of {zone} answered ({tried})"), last_error) from last_error
        raise logged(DnsError(f"no nameserver of {zone} answered ({tried}): {last_error}"), last_error) \
            from last_error

    def _servers(self, response: dns.message.Message, nameservers: tuple[str, ...]) -> list[tuple[str, str]]:
        """(name, IPv4) for the referral's nameservers: glue from the response first, then normal lookups."""
        glue = {}
        for rrset in response.additional:
            if rrset.rdtype == dns.rdatatype.A:
                glue.setdefault(rrset.name.to_text(), rrset[0].address)
        servers = [(ns, glue[ns]) for ns in nameservers if ns in glue]
        for ns in nameservers:
            if len(servers) >= SERVERS_TRIED:
                break
            if ns in glue:
                continue
            try:
                record = self._resolver.lookup(ns, dns.rdatatype.A)
            except DnsError:
                continue  # already logged; try the next nameserver
            if record:
                servers.append((ns, record.values[0]))
        if not servers:
            raise logged(DnsError(f"no address found for any nameserver: {', '.join(nameservers)}"))
        return servers


def _step(zone: str, server: str, ip: str, rtt_ms: int, response: dns.message.Message) -> TraceStep:
    """Read one response: an answer, or a referral (NS records for a zone closer to the name)."""
    rcode = dns.rcode.to_text(response.rcode())
    answer = tuple(f"{dns.rdatatype.to_text(rrset.rdtype)} {rdata.to_text()}"
                   for rrset in response.answer for rdata in rrset)
    if answer or response.rcode() != dns.rcode.NOERROR:
        return TraceStep(zone, server, ip, rtt_ms, rcode, answer=answer)
    for rrset in response.authority:
        referral = rrset.name.to_text()
        # NS for a zone below this one = a referral; a SOA (or NS for itself) = "no such record here"
        if rrset.rdtype == dns.rdatatype.NS and referral != zone:
            return TraceStep(zone, server, ip, rtt_ms, rcode, referral=referral,
                             nameservers=tuple(sorted(rdata.target.to_text() for rdata in rrset)))
    return TraceStep(zone, server, ip, rtt_ms, rcode)
