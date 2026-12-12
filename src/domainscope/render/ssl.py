from domainscope.checks.ssl import SslResult
from domainscope.helpers.printer import Printer, Status
from domainscope.render.findings import render_findings
from domainscope.render.format import day, days_left

SANS_SHOWN = 5  # without -v; certificates can list hundreds


def render_ssl(result: SslResult, printer: Printer,
               verbosity: int = 0, show_findings: bool = True) -> None:
    """Print an SslResult: findings, the certificate, then (with -v) the chain the server sent."""
    render_findings(printer, result.findings, show_findings)
    if result.error is not None:
        return
    cert = result.certificate

    with printer.section("SSL Certificate"):
        trusted = "yes" if result.trusted else f"no ({result.verify_error})"
        printer.line("Trusted", trusted, status=Status.from_bool(result.trusted))
        printer.line("Subject", cert.subject)
        printer.line("Issuer", cert.issuer)
        if verbosity >= 1:
            printer.line("Valid from", day(cert.not_before))
        printer.line("Expires", f"{day(cert.not_after)} ({days_left(cert.not_after)})")
        shown = cert.sans if verbosity >= 1 else cert.sans[:SANS_SHOWN]
        for name in shown:
            printer.line("SAN", name)
        if len(cert.sans) > len(shown):
            printer.line("SAN", f"... {len(cert.sans) - len(shown)} more (-v shows all)")
        printer.line("Server", _server(result))
        printer.line("Protocol", f"{result.protocol} ({result.cipher})")
        if verbosity >= 1:
            printer.line("Serial", cert.serial)

    if verbosity >= 1:
        with printer.section("Certificate Chain"):
            for position, link in enumerate((cert, *result.chain)):
                printer.line(f"#{position}", f"{link.subject} (issued by {link.issuer}, expires {day(link.not_after)})")


def _server(result: SslResult) -> str:
    """'192.0.2.10 port 587 (STARTTLS, pinned with --ip)'"""
    notes = []
    if result.starttls:
        notes.append("STARTTLS")
    if result.pinned:
        notes.append("pinned with --ip")
    server = f"{result.ip} port {result.port}"
    return f"{server} ({', '.join(notes)})" if notes else server
