from dataclasses import dataclass, field
from datetime import datetime, timezone

import httpx

from domainscope.checks.ptr import PtrCheck
from domainscope.exceptions import (
    InvalidDomainError, InvalidIpError, WhoisError, WhoisNotFoundError, WhoisRejectedError, RdapUnsupportedError,
)
from domainscope.helpers.config import Config
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.http import make_client
from domainscope.helpers.rdap import RdapClient, find_entity, vcard
from domainscope.helpers.target import Target, DomainTarget, IPTarget
from domainscope.helpers.whois43 import WhoisClient

# RDAP status (lowercase, spaced) -> the finding it raises.
STATUS_FINDINGS = {
    "client hold": ("DOMAIN_ON_HOLD", "The registrar has put the domain on hold (clientHold): "
                    "it is removed from DNS and won't resolve. Usually unpaid renewal or a registrar issue."),
    "server hold": ("DOMAIN_ON_HOLD", "The registry has put the domain on hold (serverHold): "
                    "it is removed from DNS and won't resolve. Usually a legal or abuse case."),
    "redemption period": ("DOMAIN_IN_REDEMPTION", "The domain expired and is in the redemption period: "
                          "only the last owner can still restore it, usually for a fee."),
    "pending delete": ("DOMAIN_PENDING_DELETE", "The domain is about to be deleted by the registry; "
                       "it can't be renewed any more and will become available soon."),
}


@dataclass
class DomainWhoisResult:
    """Registration data of a domain, from RDAP, or raw text from classic WHOIS when the TLD has no RDAP."""
    target: DomainTarget
    domain: str = ""                   # the name actually looked up (may be shorter than the target)
    source: str = ""                   # RDAP URL or WHOIS server
    registered: bool | None = None     # None = unknown (classic WHOIS text isn't parsed)
    statuses: tuple[str, ...] = ()
    registrar: str | None = None
    abuse_email: str | None = None
    created: datetime | None = None
    expires: datetime | None = None
    updated: datetime | None = None
    nameservers: tuple[str, ...] = ()
    events: tuple[tuple[str, datetime], ...] = ()  # every RDAP event (action, date), as the registry lists them
    raw: str | None = None             # classic WHOIS answer
    findings: list[Finding] = field(default_factory=list)
    error: WhoisError | None = None


@dataclass
class IpWhoisResult:
    """Who an IP belongs to (its network's RDAP record), plus its reverse DNS name."""
    target: IPTarget
    source: str = ""
    network: str | None = None         # the RIR's handle, e.g. NET-8-8-8-0-2
    name: str | None = None
    ip_range: str | None = None        # "first - last"
    country: str | None = None
    organisation: str | None = None
    abuse_email: str | None = None
    events: tuple[tuple[str, datetime], ...] = ()
    ptr: tuple[str, ...] = ()
    findings: list[Finding] = field(default_factory=list)
    error: WhoisError | None = None


class DomainWhoisCheck:
    """RDAP first; classic WHOIS when the TLD has no RDAP server."""

    def __init__(self, target: Target | str, warn_days: int = Config.domain_expiry_warn_days, http: httpx.Client | None = None):
        if isinstance(target, str):
            target = Target.parse(target)
        if not isinstance(target, DomainTarget):
            raise InvalidDomainError(f"{target.host} is an IP address, not a domain")
        self.target = target
        self._warn_days = warn_days
        self._http = http

    def run(self) -> DomainWhoisResult:
        result = DomainWhoisResult(self.target)
        try:
            self._rdap(result)
        except RdapUnsupportedError:
            try:
                self._classic(result)
            except WhoisError as e:
                _failed(result, e)
        except WhoisError as e:
            _failed(result, e)
        return result

    def _rdap(self, result: DomainWhoisResult) -> None:
        rdap = RdapClient(self._http or make_client())
        candidates = _candidates(self.target.name)
        for name in candidates:
            try:
                url, record = rdap.domain(name)
            except WhoisNotFoundError:
                continue  # e.g. www.example.com isn't registered itself; try example.com
            except WhoisRejectedError:
                if name == candidates[-1]:
                    raise
                continue  # .org answers 400 (not 404) for www.example.org; try example.org
            result.domain, result.source, result.registered = name, url, True
            self._fill(result, record)
            return
        result.domain, result.registered = candidates[-1], False
        result.findings.append(Finding(Severity.WARNING, "DOMAIN_AVAILABLE",
                                       f"{candidates[-1]} is not registered: the registry has no record of it."))

    def _fill(self, result: DomainWhoisResult, record: dict) -> None:
        result.statuses = tuple(record.get("status", []))
        registrar = find_entity(record, "registrar")
        result.registrar = vcard(registrar, "fn")
        result.abuse_email = vcard(find_entity(registrar or {}, "abuse"), "email")
        result.events = _events(record)
        events = dict(result.events)
        result.created, result.expires, result.updated = (
            events.get("registration"), events.get("expiration"), events.get("last changed"))
        result.nameservers = tuple(ns["ldhName"].lower() for ns in record.get("nameservers", []) if "ldhName" in ns)
        result.findings += self._status_findings(result.statuses) + self._expiry_findings(result.expires)

    @staticmethod
    def _status_findings(statuses: tuple[str, ...]) -> list[Finding]:
        found = {}  # code -> message; client + server hold are one finding, the first message wins
        for status in statuses:
            if status.lower() in STATUS_FINDINGS:
                code, message = STATUS_FINDINGS[status.lower()]
                found.setdefault(code, message)
        return [Finding(Severity.CRITICAL, code, message) for code, message in found.items()]

    def _expiry_findings(self, expires: datetime | None) -> list[Finding]:
        if not expires:
            return []
        days_left = (expires - datetime.now(timezone.utc)).days
        if days_left < 0:
            return [Finding(Severity.CRITICAL, "DOMAIN_EXPIRED", f"The domain expired {-days_left} days ago.")]
        if days_left < self._warn_days:
            return [Finding(Severity.WARNING, "DOMAIN_EXPIRING", f"The domain expires in {days_left} days.")]
        return []

    def _classic(self, result: DomainWhoisResult) -> None:
        # shortcut: only a leading "www." is stripped; a public suffix list would find the registered name exactly
        name = self.target.name.removeprefix("www.")
        result.domain = name
        result.source, result.raw = WhoisClient().lookup(name)


class IpWhoisCheck:
    """The RDAP record of the network an IP belongs to, plus its PTR name."""

    def __init__(self, target: Target | str, http: httpx.Client | None = None):
        if isinstance(target, str):
            target = Target.parse(target)
        if not isinstance(target, IPTarget):
            raise InvalidIpError(f"{target.host} is not an IP address")
        self.target = target
        self._http = http

    def run(self) -> IpWhoisResult:
        result = IpWhoisResult(self.target)
        result.ptr = PtrCheck(self.target).run().names  # bonus line; a failed PTR just stays empty
        try:
            result.source, record = RdapClient(self._http or make_client()).ip(self.target.ip)
        except WhoisError as e:
            _failed(result, e)
            return result
        result.network, result.name, result.country = record.get("handle"), record.get("name"), record.get("country")
        if record.get("startAddress"):
            result.ip_range = f"{record['startAddress']} - {record.get('endAddress', '?')}"
        result.organisation = vcard(find_entity(record, "registrant"), "fn")
        result.events = _events(record)
        result.abuse_email = vcard(find_entity(record, "abuse"), "email")
        return result


# Second-level labels that ccTLDs sell names under (example.co.uk): never look up "co.uk" itself.
# shortcut: a short list, not the public suffix list; switch to the PSL if a wrong registry suffix shows up.
CCTLD_SECOND_LEVELS = {"co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go"}


def _candidates(name: str) -> list[str]:
    """www.shop.example.com -> [www.shop.example.com, shop.example.com, example.com]
    (never below 2 labels; 3 under a ccTLD second level such as .co.uk)."""
    labels = name.split(".")
    shortest = 2
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in CCTLD_SECOND_LEVELS:
        shortest = 3
    return [".".join(labels[i:]) for i in range(max(len(labels) - shortest + 1, 1))]


def _events(record: dict) -> tuple[tuple[str, datetime], ...]:
    """(action, date) of every RDAP event with a readable date, e.g. ("last changed", 2024-01-02)."""
    events = ((event.get("eventAction"), _date(event.get("eventDate"))) for event in record.get("events", []))
    return tuple((action, date) for action, date in events if action and date)


def _date(value: str | None) -> datetime | None:
    """RDAP dates are ISO 8601 ('2028-09-14T04:00:00Z'); anything unparsable becomes None."""
    try:
        parsed = datetime.fromisoformat(value) if value else None
    except ValueError:
        return None
    if parsed and parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)  # no zone given: RDAP dates are UTC
    return parsed


def _failed(result, error: WhoisError) -> None:
    result.error = error
    result.findings.append(Finding(Severity.WARNING, "WHOIS_LOOKUP_FAILED", f"Registration lookup failed: {error}"))
