from domainscope.checks.recon import ReconResult
from domainscope.helpers.printer import Printer
from domainscope.render.dns import render_dns
from domainscope.render.findings import render_findings
from domainscope.render.http import render_http
from domainscope.render.ssl import render_ssl
from domainscope.render.whois import render_domain_whois


def render_recon(result: ReconResult, printer: Printer,
                 verbosity: int = 0, show_findings: bool = True) -> None:
    """One Findings section for everything (root causes first), then each check's data."""
    render_findings(printer, result.all_findings(), show_findings)
    render_domain_whois(result.whois, printer, verbosity, show_findings=False)
    render_dns(result.dns, printer, verbosity, show_findings=False)
    render_ssl(result.ssl, printer, verbosity, show_findings=False)
    render_http(result.http, printer, verbosity, show_findings=False)
