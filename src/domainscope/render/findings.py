from domainscope.helpers.findings import Finding
from domainscope.helpers.printer import Printer


def render_findings(printer: Printer, findings: list[Finding], show: bool = True) -> None:
    """Print the findings section first, so problems are seen before raw data."""
    if not show or not findings:
        return
    with printer.section("Findings"):
        for finding in findings:
            printer.finding(finding)
