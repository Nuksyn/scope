from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from domainscope.checks.dns import DnsCheck, DnsResult
from domainscope.checks.http import HttpCheck, HttpResult
from domainscope.checks.ssl import SslCheck, SslResult
from domainscope.checks.whois import DomainWhoisCheck, DomainWhoisResult
from domainscope.exceptions import InvalidDomainError
from domainscope.helpers.config import Config
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.target import Target, DomainTarget

# whois findings that keep a domain out of DNS (or soon will)
REGISTRATION_PROBLEMS = {"DOMAIN_AVAILABLE", "DOMAIN_ON_HOLD", "DOMAIN_EXPIRED",
                         "DOMAIN_IN_REDEMPTION", "DOMAIN_PENDING_DELETE"}
ADDRESS_TYPES = {"A", "AAAA", "CNAME"}


@dataclass
class ReconResult:
    """whois + dns + ssl + http for one domain, plus findings that only show up across them."""
    target: DomainTarget
    whois: DomainWhoisResult
    dns: DnsResult
    ssl: SslResult
    http: HttpResult
    findings: list[Finding] = field(default_factory=list)  # correlation findings only

    def all_findings(self) -> list[Finding]:
        """Root causes first, then each check's own findings, in display order."""
        return [*self.findings, *self.whois.findings, *self.dns.findings,
                *self.ssl.findings, *self.http.findings]


class ReconCheck:
    """Runs the four quick checks in parallel, then looks for one root cause behind their problems."""

    def __init__(self, target: Target | str, config: Config = Config()):
        if isinstance(target, str):
            target = Target.parse(target)
        if not isinstance(target, DomainTarget):
            raise InvalidDomainError(f"{target.host} is an IP address; recon needs a domain "
                                     "(for an IP use whois, ssl or http)")
        self.target = target
        self._config = config

    def run(self) -> ReconResult:
        checks = (
            DomainWhoisCheck(self.target, warn_days=self._config.domain_expiry_warn_days),
            DnsCheck(self.target),
            SslCheck(self.target, warn_days=self._config.ssl_expiry_warn_days),
            HttpCheck(self.target),
        )
        with ThreadPoolExecutor(max_workers=len(checks)) as pool:
            # map keeps the order of `checks`, whichever finishes first; a real bug re-raises here
            whois, dns, ssl, http = pool.map(lambda check: check.run(), checks)
        return ReconResult(self.target, whois, dns, ssl, http, correlate(whois, dns, ssl, http))


def correlate(whois: DomainWhoisResult, dns: DnsResult, ssl: SslResult, http: HttpResult) -> list[Finding]:
    """Findings that explain other checks' failures (e.g. 'the site is down because the domain is on hold')."""
    findings = []
    site_down = http.error is not None or ssl.error is not None
    registration = sorted({f.code for f in whois.findings} & REGISTRATION_PROBLEMS)
    if registration and (dns.error is not None or site_down):
        findings.append(Finding(
            Severity.CRITICAL, "RECON_REGISTRATION_BLOCKS_SITE",
            f"The domain's registration ({', '.join(registration)}) explains the DNS/website failures: "
            "sort it out at the registrar first; nothing on the server will help until then."))
    elif dns.error is None and site_down and not {r.rtype for r in dns.records} & ADDRESS_TYPES:
        findings.append(Finding(
            Severity.CRITICAL, "RECON_NO_ADDRESS",
            f"{dns.target.name} has no A, AAAA or CNAME record, so there is no server to connect to: "
            "that is why SSL and HTTP fail. Add the website's address in DNS."))
    if ssl.trusted is False and http.error is not None:
        findings.append(Finding(
            Severity.CRITICAL, "RECON_CERT_BREAKS_SITE",
            f"Browsers refuse the site because its certificate isn't trusted ({ssl.verify_error}). "
            "Fix the certificate; the web server itself may be fine."))
    return findings
