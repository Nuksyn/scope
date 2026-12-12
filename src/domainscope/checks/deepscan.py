from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from domainscope.checks.dns import DnsCheck, DnsResult
from domainscope.checks.email import EmailCheck, EmailResult
from domainscope.checks.recon import ReconCheck, ReconResult
from domainscope.helpers.config import Config
from domainscope.helpers.findings import Finding
from domainscope.helpers.target import Target

PROPAGATION_TYPES = ("A", "MX", "SOA")  # SOA carries the zone's serial: a different one = a change not seen yet


@dataclass
class DeepScanResult:
    """recon, plus the slower checks: the DNSSEC chain, propagation and the mail setup."""
    target: Target
    recon: ReconResult
    dnssec: DnsResult
    propagation: DnsResult
    email: EmailResult

    @property
    def findings(self) -> list[Finding]:
        """Every part's findings, in display order (recon's root causes first)."""
        return [*self.recon.all_findings(), *self.dnssec.findings,
                *self.propagation.findings, *self.email.findings]


class DeepScanCheck:
    """Runs recon, the DNSSEC chain, propagation and email in parallel."""

    def __init__(self, target: Target | str, config: Config = Config()):
        self._recon = ReconCheck(target, config)  # parses the target and rejects IPs
        self.target = self._recon.target
        self._dns = DnsCheck(self.target)
        self._email = EmailCheck(self.target)

    def run(self) -> DeepScanResult:
        jobs = (self._recon.run, self._dns.dnssec, lambda: self._dns.propagation(PROPAGATION_TYPES), self._email.run)
        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            recon, dnssec, propagation, email = pool.map(lambda job: job(), jobs)
        return DeepScanResult(self.target, recon, dnssec, propagation, email)
