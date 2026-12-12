from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum
import ipaddress
import itertools

import dns.rdatatype

from domainscope.exceptions import DnsError
from domainscope.helpers.resolver import DnsResolver

MAX_WORKERS = 20
LISTED_NETWORK = ipaddress.ip_network("127.0.0.0/8")    # blocklists answer "listed" with an address in here
REFUSED_NETWORK = ipaddress.ip_network("127.255.255.0/24")  # ...but this range means "I won't answer you"


@dataclass(frozen=True)
class Blocklist:
    """One DNS blocklist: a display name and the DNS zone it's queried under."""
    name: str
    zone: str


# Free, well-known IP blocklists. SORBS is left out: it was shut down in 2024.
DEFAULT_BLOCKLISTS = (
    Blocklist("Spamhaus ZEN", "zen.spamhaus.org"),
    Blocklist("SpamCop", "bl.spamcop.net"),
    Blocklist("Barracuda", "b.barracudacentral.org"),
    Blocklist("UCEPROTECT L1", "dnsbl-1.uceprotect.net"),
    Blocklist("PSBL", "psbl.surriel.com"),
    Blocklist("Mailspike", "bl.mailspike.net"),
)


class ListingStatus(Enum):
    LISTED = "listed"
    NOT_LISTED = "not listed"
    NOT_CHECKED = "not checked"   # e.g. an IPv6 address: most blocklists only cover IPv4
    ERROR = "error"               # no usable answer: timeout, refusal, unexpected reply


@dataclass(frozen=True)
class BlocklistResult:
    """The answer of one blocklist about one IP."""
    ip: str
    blocklist: Blocklist
    status: ListingStatus
    codes: tuple[str, ...] = ()   # the 127.x.x.x answers, e.g. ("127.0.0.2",); they say why it's listed
    reason: str | None = None     # the list's TXT explanation when listed (untrusted text)
    error: str | None = None      # why the status is ERROR or NOT_CHECKED


def query_name(ip: ipaddress.IPv4Address, zone: str) -> str:
    """1.2.3.4 + zen.spamhaus.org -> 4.3.2.1.zen.spamhaus.org"""
    # reverse_pointer is "4.3.2.1.in-addr.arpa": keep the reversed octets, swap the suffix for the zone
    return ip.reverse_pointer.removesuffix("in-addr.arpa") + zone


class BlocklistChecker:
    """Looks IPs up on DNS blocklists, all queries in parallel."""

    def __init__(self, blocklists: tuple[Blocklist, ...] = DEFAULT_BLOCKLISTS, nameserver: str | None = None):
        self.blocklists = blocklists
        self._resolver = DnsResolver(nameserver)

    def check(self, ips: tuple[str, ...]) -> tuple[BlocklistResult, ...]:
        """Every IP against every list; results ordered by IP, then by list order."""
        pairs = list(itertools.product(ips, self.blocklists))  # (ip1, list1), (ip1, list2), ... (ip2, list1) ...
        if not pairs:
            return ()
        with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(pairs))) as pool:
            # map() hands results back in the order of the pairs, whichever finishes first
            return tuple(pool.map(lambda pair: self._check_one(*pair), pairs))

    def _check_one(self, ip_text: str, blocklist: Blocklist) -> BlocklistResult:
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            return BlocklistResult(ip_text, blocklist, ListingStatus.ERROR, error="not an IP address")
        if ip.version == 6:
            return BlocklistResult(ip_text, blocklist, ListingStatus.NOT_CHECKED,
                                   error="IPv6 isn't checked (most blocklists only cover IPv4)")

        name = query_name(ip, blocklist.zone)
        try:
            records = self._resolver.lookup(name, dns.rdatatype.A, missing_ok=True)  # NXDOMAIN = not listed
        except DnsError as e:
            return BlocklistResult(ip_text, blocklist, ListingStatus.ERROR, error=str(e))
        if records is None:  # NXDOMAIN, or no A record: not a listing
            return BlocklistResult(ip_text, blocklist, ListingStatus.NOT_LISTED)

        codes = records.values
        answers = [ipaddress.ip_address(code) for code in codes]
        if any(answer in REFUSED_NETWORK for answer in answers):
            # e.g. Spamhaus 127.255.255.254: queried through a public resolver (8.8.8.8, 1.1.1.1...)
            return BlocklistResult(ip_text, blocklist, ListingStatus.ERROR, codes,
                                   error="query refused by the blocklist (public resolver?)")
        if not all(answer in LISTED_NETWORK for answer in answers):
            # e.g. an ISP resolver redirecting unknown names to its own search page
            return BlocklistResult(ip_text, blocklist, ListingStatus.ERROR, codes,
                                   error=f"unexpected answer {', '.join(codes)}")
        return BlocklistResult(ip_text, blocklist, ListingStatus.LISTED, codes, reason=self._reason(name))

    def _reason(self, name: str) -> str | None:
        """The list's TXT explanation for a listing, if it publishes one."""
        try:
            records = self._resolver.lookup(name, dns.rdatatype.TXT)
        except DnsError:  # the listing itself is already known; a missing reason isn't worth failing for
            return None
        if records is None:
            return None
        # TXT values come back dig-style, quoted: '"Listed by ..."'
        return "; ".join(value.strip('"') for value in records.values)
