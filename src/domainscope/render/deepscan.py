from domainscope.checks.deepscan import DeepScanResult
from domainscope.helpers.printer import Printer
from domainscope.render.dns import render_dns
from domainscope.render.email import render_email
from domainscope.render.findings import render_findings
from domainscope.render.recon import render_recon


def render_deepscan(result: DeepScanResult, printer: Printer,
                    verbosity: int = 0, show_findings: bool = True) -> None:
    """One Findings section for everything, then each part's data."""
    render_findings(printer, result.findings, show_findings)
    render_recon(result.recon, printer, verbosity, show_findings=False)
    render_dns(result.dnssec, printer, verbosity, show_findings=False)
    render_dns(result.propagation, printer, verbosity, show_findings=False)
    render_email(result.email, printer, verbosity, show_findings=False)
