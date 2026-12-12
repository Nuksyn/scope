from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from importlib.resources import files
import re
import tomllib

import dns.rdatatype

from domainscope.exceptions import DnsError, DnsNxDomainError, InvalidDomainError
from domainscope.helpers.dnsbl import BlocklistChecker, BlocklistResult, ListingStatus
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.resolver import DnsResolver
from domainscope.helpers.target import Target, DomainTarget

MX_HOSTS_CHECKED = 3       # blocklists: the first few mail servers are enough to spot a problem
SPF_LOOKUP_LIMIT = 10      # RFC 7208: more DNS lookups than this = permanent error, SPF fails
SELECTOR_THREADS = 8
WILDCARD_PROBE = "domainscope-wildcard-probe"  # a selector nobody uses: a key here means *._domainkey exists
QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')  # one "..." piece of a TXT value (\" inside allowed)


@dataclass(frozen=True)
class Selector:
    """One entry of data/dkim_selectors.toml."""
    name: str
    provider: str
    cname_suffixes: tuple[str, ...] = ()
    mx_suffixes: tuple[str, ...] = ()
    spf_includes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Spf:
    record: str
    lookups: int                          # DNS lookups needed to evaluate it, includes followed
    includes: tuple[str, ...] = ()        # top-level include: domains
    broken_includes: tuple[str, ...] = () # includes that have no (single) SPF record
    all_term: str | None = None           # e.g. "-all", "~all"; None = no all at the end


@dataclass(frozen=True)
class Dmarc:
    record: str
    tags: dict[str, str]                  # e.g. {"v": "DMARC1", "p": "reject", "rua": "mailto:..."}


@dataclass(frozen=True)
class DkimKey:
    selector: str
    provider: str
    confidence: str                       # "confirmed", "consistent" or "name only"
    cname: str | None = None              # where the selector points, if it's a CNAME
    revoked: bool = False                 # p= is empty: the key was deliberately withdrawn


@dataclass
class EmailResult:
    """The domain's mail setup: MX, SPF, DMARC and the DKIM keys found at known selectors."""
    target: DomainTarget
    mx: tuple[tuple[int, str], ...] = ()  # (preference, host), lowest preference first
    spf: Spf | None = None
    dmarc: Dmarc | None = None
    dkim: tuple[DkimKey, ...] = ()
    dkim_wildcard: str | None = None      # the record behind *._domainkey, if the domain has one
    selectors_tried: int = 0
    blocklists: tuple[BlocklistResult, ...] = ()  # the MX servers' IPs on each blocklist
    failed: dict[str, DnsError] = field(default_factory=dict)  # part ("MX", "SPF"...) -> why it failed
    findings: list[Finding] = field(default_factory=list)
    error: DnsError | None = None


def load_selectors() -> tuple[Selector, ...]:
    """The DKIM selectors bundled in the package (data/dkim_selectors.toml)."""
    text = files("domainscope").joinpath("data/dkim_selectors.toml").read_text(encoding="utf-8")
    selectors = []
    for entry in tomllib.loads(text)["selector"]:
        for key, value in entry.items():
            if isinstance(value, list):
                entry[key] = tuple(value)  # TOML arrays come as lists; the frozen dataclass wants tuples
        selectors.append(Selector(**entry))
    return tuple(selectors)


class EmailCheck:
    """Checks a domain's mail DNS: MX, SPF (with its lookup limit), DMARC and DKIM."""

    def __init__(self, target: Target | str, selectors: tuple[Selector, ...] | None = None,
                 nameserver: str | None = None):
        if isinstance(target, str):
            target = Target.parse(target)
        if not isinstance(target, DomainTarget):
            raise InvalidDomainError(f"{target.host} is an IP address; mail records belong to domains")
        self.target = target
        self._selectors = selectors if selectors is not None else load_selectors()
        self.nameserver = nameserver  # None = the machine's own resolver
        self._resolver = DnsResolver(nameserver)

    def run(self) -> EmailResult:
        result = EmailResult(self.target)
        domain = self.target.name
        try:
            result.mx = self._mx(domain)
        except DnsNxDomainError as e:
            result.error = e
            result.findings.append(Finding(Severity.CRITICAL, "EMAIL_DOMAIN_NXDOMAIN",
                                           f"{domain} doesn't exist in DNS, so it can't send or receive mail."))
            return result
        except DnsError as e:
            result.failed["MX"] = e

        # Each part runs on its own: one failed lookup never hides the others.
        steps = (("SPF", self._check_spf), ("DMARC", self._check_dmarc), ("DKIM", self._check_dkim),
                 ("Blocklists", self._check_blocklists))
        for part, step in steps:
            try:
                step(result)
            except DnsError as e:
                result.failed[part] = e
        result.findings += self._mx_findings(result) + self._failed_findings(result)
        return result

    # --- MX ---------------------------------------------------------------------------------

    def _mx(self, domain: str) -> tuple[tuple[int, str], ...]:
        records = self._resolver.lookup(domain, dns.rdatatype.MX)
        if records is None:
            return ()
        pairs = []
        for value in records.values:  # "10 mx.example.com."
            preference, host = value.split()
            pairs.append((int(preference), host.rstrip(".").lower()))
        return tuple(sorted(pairs))

    @staticmethod
    def _mx_findings(result: EmailResult) -> list[Finding]:
        if "MX" in result.failed:
            return []
        if not result.mx:
            return [Finding(Severity.WARNING, "EMAIL_NO_MX", "No MX record: senders fall back to the domain's "
                                                             "A record, which usually means mail doesn't arrive.")]
        if result.mx == ((0, ""),):  # "0 ." = null MX (RFC 7505), stored as "" after rstrip(".")
            return [Finding(Severity.INFO, "EMAIL_NULL_MX", "Null MX: the domain says it accepts no mail.")]
        return []

    # --- SPF --------------------------------------------------------------------------------

    def _check_spf(self, result: EmailResult) -> None:
        records = self._spf_records(self.target.name)
        if not records:
            result.findings.append(Finding(Severity.WARNING, "EMAIL_SPF_MISSING",
                                           "No SPF record: receivers can't tell which servers may send for "
                                           "this domain, so its mail is more likely to land in spam."))
            return
        if len(records) > 1:
            result.findings.append(Finding(Severity.CRITICAL, "EMAIL_SPF_MULTIPLE",
                                           f"{len(records)} SPF records: SPF fails completely (permerror). "
                                           "Merge them into one."))
            return
        result.spf = self._analyse_spf(records[0])
        result.findings += _spf_findings(result.spf)

    def _spf_records(self, domain: str) -> list[str]:
        return [text for text in self._txt(domain) if text.lower().startswith("v=spf1")]

    def _analyse_spf(self, record: str) -> Spf:
        includes, broken = [], []
        lookups = self._count_lookups(record, includes, broken, seen={self.target.name}, top=True)
        terms = record.split()[1:]
        all_term = next((term for term in terms if term.lstrip("+-~?").lower() == "all"), None)
        return Spf(record, lookups, tuple(includes), tuple(broken), all_term)

    def _count_lookups(self, record: str, includes: list, broken: list, seen: set, top: bool = False) -> int:
        """DNS lookups this record costs, following include: and redirect= into other records."""
        count = 0
        for term in record.split()[1:]:
            mechanism = term.lstrip("+-~?").lower()
            if mechanism.startswith(("include:", "redirect=")):
                count += 1
                domain = re.split("[:=]", mechanism, maxsplit=1)[1]
                if top and mechanism.startswith("include:"):
                    includes.append(domain)
                if domain in seen:
                    continue  # an include loop: counted once, not followed forever
                seen.add(domain)
                nested = self._spf_records(domain)
                if len(nested) != 1:
                    broken.append(domain)
                    continue
                count += self._count_lookups(nested[0], includes, broken, seen)
            elif mechanism in ("a", "mx", "ptr") or mechanism.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "exists:")):
                count += 1
        return count

    # --- DMARC ------------------------------------------------------------------------------

    def _check_dmarc(self, result: EmailResult) -> None:
        records = [text for text in self._txt(f"_dmarc.{self.target.name}") if text.lower().startswith("v=dmarc1")]
        if not records:
            result.findings.append(Finding(Severity.WARNING, "EMAIL_DMARC_MISSING",
                                           "No DMARC record: nothing tells receivers what to do with mail that "
                                           "fails SPF/DKIM, and big providers (Gmail, Yahoo) want one."))
            return
        if len(records) > 1:
            result.findings.append(Finding(Severity.CRITICAL, "EMAIL_DMARC_MULTIPLE",
                                           f"{len(records)} DMARC records: receivers ignore DMARC completely."))
            return
        tags = {}
        for part in records[0].split(";"):
            key, _, value = part.partition("=")
            if key.strip():
                tags[key.strip().lower()] = value.strip()
        result.dmarc = Dmarc(records[0], tags)
        policy = tags.get("p", "").lower()
        if policy not in ("none", "quarantine", "reject"):
            result.findings.append(Finding(Severity.CRITICAL, "EMAIL_DMARC_INVALID",
                                           f"The DMARC record has no valid policy (p={policy or 'missing'})."))
        elif policy == "none":
            result.findings.append(Finding(Severity.INFO, "EMAIL_DMARC_MONITOR_ONLY",
                                           "DMARC policy is p=none: reports only, failing mail isn't blocked."))

    # --- DKIM -------------------------------------------------------------------------------

    def _check_dkim(self, result: EmailResult) -> None:
        result.selectors_tried = len(self._selectors)
        # A wildcard (*._domainkey) answers for every selector name; e.g. "v=DKIM1; p=" on
        # domains that send no mail. Probe it first so it isn't mistaken for real keys.
        wildcard = self._dkim_texts(WILDCARD_PROBE)
        result.dkim_wildcard = wildcard[0] if wildcard else None
        with ThreadPoolExecutor(SELECTOR_THREADS) as pool:  # independent lookups: run them in parallel
            found = pool.map(lambda selector: self._dkim_key(selector, result), self._selectors)
        result.dkim = tuple(key for key in found if key)
        if result.dkim_wildcard and _is_revoked(result.dkim_wildcard):
            result.findings.append(Finding(Severity.INFO, "EMAIL_DKIM_WILDCARD_REVOKED",
                                           "Every DKIM selector is revoked by a wildcard (*._domainkey, p= empty): "
                                           "typical for a domain that sends no mail."))
        elif not result.dkim:
            result.findings.append(Finding(Severity.INFO, "EMAIL_DKIM_NOT_FOUND",
                                           f"No DKIM key at the {result.selectors_tried} known selectors. DKIM may "
                                           "still use another one: an email's DKIM-Signature header shows it (s=)."))

    def _dkim_key(self, selector: Selector, result: EmailResult) -> DkimKey | None:
        texts = self._dkim_texts(selector.name)
        if not texts or texts[0] == result.dkim_wildcard:
            return None  # nothing there, or only the wildcard answering
        name = f"{selector.name}._domainkey.{self.target.name}"
        cname_record = self._resolver.lookup(name, dns.rdatatype.CNAME, missing_ok=True)
        cname = cname_record.values[0].rstrip(".").lower() if cname_record else None
        revoked = _is_revoked(texts[0])
        return DkimKey(selector.name, selector.provider, _confidence(selector, cname, result), cname, revoked)

    def _dkim_texts(self, selector: str) -> list[str]:
        """DKIM key records at <selector>._domainkey.<domain> (the resolver follows a CNAME itself)."""
        return [text for text in self._txt(f"{selector}._domainkey.{self.target.name}") if "p=" in text]

    # --- blocklists --------------------------------------------------------------------------

    def _check_blocklists(self, result: EmailResult) -> None:
        ips = []
        for _, host in result.mx[:MX_HOSTS_CHECKED]:
            if not host:
                continue  # null MX
            records = self._resolver.lookup(host, dns.rdatatype.A, missing_ok=True)
            for ip in records.values if records else ():
                if ip not in ips:
                    ips.append(ip)
        result.blocklists = BlocklistChecker(nameserver=self.nameserver).check(tuple(ips))
        for listing in result.blocklists:
            if listing.status is ListingStatus.LISTED:
                result.findings.append(Finding(
                    Severity.WARNING, "EMAIL_BLOCKLISTED",
                    f"Mail server {listing.ip} is listed on {listing.blocklist.name}: mail it sends may be rejected. "
                    "(This checks the MX servers; the servers that send the mail can be different.)"))

    # --- shared -----------------------------------------------------------------------------

    def _txt(self, name: str) -> list[str]:
        """Every TXT value at a name, each joined from its quoted pieces; [] if the name doesn't exist."""
        records = self._resolver.lookup(name, dns.rdatatype.TXT, missing_ok=True)
        if records is None:
            return []
        # long TXT values come in 255-byte pieces: "v=spf1 include:a ..." "include:b -all"
        return ["".join(QUOTED.findall(value)) for value in records.values]

    @staticmethod
    def _failed_findings(result: EmailResult) -> list[Finding]:
        return [Finding(Severity.WARNING, "EMAIL_LOOKUP_FAILED", f"{part} lookup failed: {error}")
                for part, error in result.failed.items()]


def _spf_findings(spf: Spf) -> list[Finding]:
    findings = []
    if spf.lookups > SPF_LOOKUP_LIMIT:
        findings.append(Finding(Severity.CRITICAL, "EMAIL_SPF_TOO_MANY_LOOKUPS",
                                f"SPF needs {spf.lookups} DNS lookups; the limit is {SPF_LOOKUP_LIMIT}, so SPF "
                                "fails (permerror). Remove unused includes or flatten them."))
    if spf.broken_includes:
        findings.append(Finding(Severity.CRITICAL, "EMAIL_SPF_BROKEN_INCLUDE",
                                f"SPF includes {', '.join(spf.broken_includes)}, which has no single SPF record: "
                                "SPF fails (permerror)."))
    qualifier = _qualifier(spf.all_term)
    if qualifier == "+":
        findings.append(Finding(Severity.CRITICAL, "EMAIL_SPF_ALLOWS_ALL",
                                "SPF ends in +all: every server in the world may send as this domain."))
    elif qualifier in (None, "?") and "redirect=" not in spf.record.lower():
        findings.append(Finding(Severity.WARNING, "EMAIL_SPF_WEAK",
                                "SPF doesn't end in -all or ~all, so mail from other servers isn't rejected."))
    return findings


def _is_revoked(dkim_record: str) -> bool:
    """An empty p= ("v=DKIM1; p=") means the key was deliberately withdrawn."""
    return re.search(r"(^|;)\s*p=\s*(;|$)", dkim_record) is not None


def _qualifier(all_term: str | None) -> str | None:
    """'-all' -> '-', 'all' -> '+' (no sign means pass), None when there is no all term."""
    if all_term is None:
        return None
    if all_term[0] in "+-~?":
        return all_term[0]
    return "+"


def _confidence(selector: Selector, cname: str | None, result: EmailResult) -> str:
    """How sure we are the key belongs to the selector's provider (see data/dkim_selectors.toml)."""
    if cname and any(_under(cname, suffix) for suffix in selector.cname_suffixes):
        return "confirmed"
    mx_hosts = [host for _, host in result.mx]
    spf_includes = result.spf.includes if result.spf else ()
    if any(_under(host, suffix) for host in mx_hosts for suffix in selector.mx_suffixes) or \
            any(_under(include, suffix) for include in spf_includes for suffix in selector.spf_includes):
        return "consistent"
    return "name only"


def _under(name: str, suffix: str) -> bool:
    """True when name is suffix or a subdomain of it: x.onmicrosoft.com yes, xonmicrosoft.com no."""
    name, suffix = name.rstrip(".").lower(), suffix.rstrip(".").lower()
    return name == suffix or name.endswith("." + suffix)
