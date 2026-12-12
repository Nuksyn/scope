from domainscope.checks.ptr import PtrResult
from domainscope.helpers.printer import Printer, Status
from domainscope.render.findings import render_findings


def render_ptr(result: PtrResult, printer: Printer,
               verbosity: int = 0, show_findings: bool = True) -> None:
    """Print a PtrResult: findings first, then each reverse name."""
    render_findings(printer, result.findings, show_findings)
    if result.error is not None:
        return

    with printer.section("Reverse DNS"):
        for name in result.names:
            printer.line("PTR", name)
        if not result.names:
            printer.line("PTR", "none", status=Status.ABSENT)
