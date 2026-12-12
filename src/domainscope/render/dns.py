from domainscope.checks.dns import DnsResult
from domainscope.helpers.printer import Printer, Status
from domainscope.render.findings import render_findings


def render_dns(result: DnsResult, printer: Printer,
               verbosity: int = 0, show_findings: bool = True) -> None:
    """Print a DnsResult: findings first, then one row per record value."""
    render_findings(printer, result.findings, show_findings)
    if result.error is not None:
        return  # e.g. NXDOMAIN: the finding already explains it, there are no records

    with printer.section("DNS Records"):
        for record_set in result.records:
            ttl = f"  (TTL {record_set.ttl}s)" if verbosity >= 1 else ""
            for value in record_set.values:
                printer.line(record_set.rtype, value + ttl)
        for rtype, error in result.failed.items():
            printer.line(rtype, str(error), status=Status.FAIL)
        if not result.records and not result.failed:
            printer.line("Records", "none found", status=Status.ABSENT)
