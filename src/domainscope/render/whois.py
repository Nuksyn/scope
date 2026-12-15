from datetime import timezone

from domainscope.checks.whois import DomainWhoisResult, IpWhoisResult
from domainscope.helpers.printer import Printer, Status
from domainscope.render.findings import render_findings
from domainscope.render.format import optional, day, days_left

MAX_KEY_LENGTH = 30  # longer text before ':' isn't a field name


def render_domain_whois(result: DomainWhoisResult, printer: Printer,
                        verbosity: int = 0, show_findings: bool = True) -> None:
    """Print a DomainWhoisResult: findings, then the registration data (or the raw WHOIS text)."""
    render_findings(printer, result.findings, show_findings)
    if result.error is not None:
        return
    if result.raw is not None:
        _render_raw(result, printer)
        return

    with printer.section("Registration"):
        printer.line("Domain", result.domain)
        printer.line("Registered", "yes" if result.registered else "no",
                     status=Status.OK if result.registered else Status.ABSENT)
        if not result.registered:
            return
        optional(printer, "Registrar", result.registrar)
        optional(printer, "Created", day(result.created))
        if result.expires:
            printer.line("Expires", f"{day(result.expires)} ({days_left(result.expires)})")
        for status in result.statuses:
            printer.line("Status", status)
        for nameserver in result.nameservers:
            printer.line("Nameserver", nameserver)
        optional(printer, "Abuse", result.abuse_email)
        if verbosity >= 1:
            _render_events(result.events, printer)
            printer.line("Source", result.source)


def render_ip_whois(result: IpWhoisResult, printer: Printer,
                    verbosity: int = 0, show_findings: bool = True) -> None:
    """Print an IpWhoisResult: findings, then who owns the IP's network, then its PTR."""
    render_findings(printer, result.findings, show_findings)
    with printer.section("IP Registration"):
        if result.error is None:
            optional(printer, "Network", result.network)
            optional(printer, "Name", result.name)
            optional(printer, "Range", result.ip_range)
            optional(printer, "Country", result.country)
            optional(printer, "Organisation", result.organisation)
            optional(printer, "Abuse", result.abuse_email)
            if verbosity >= 1:
                _render_events(result.events, printer)
                printer.line("Source", result.source)
        for name in result.ptr:  # shown even when RDAP failed: it's a separate lookup
            printer.line("PTR", name)
        if not result.ptr:
            printer.line("PTR", "none", status=Status.ABSENT)


def _render_events(events, printer: Printer) -> None:
    """-v: every RDAP event with its full time, e.g. 'Last changed :: 2024-01-02 10:15 UTC'."""
    for action, date in events:
        printer.line(action.capitalize(), f"{date.astimezone(timezone.utc):%Y-%m-%d %H:%M} UTC")


def _render_raw(result: DomainWhoisResult, printer: Printer) -> None:
    """Classic WHOIS has no fixed format: show its 'key: value' lines as rows, skipping comments."""
    with printer.section(f"WHOIS ({result.source})"):
        for line in result.raw.splitlines():
            line = line.strip()
            if not line or line.startswith(("%", "#")):
                continue
            key, colon, value = line.partition(":")
            # a long "key" is a sentence (disclaimers), "//" after it is a URL: show those lines whole
            if colon and value.strip() and len(key) <= MAX_KEY_LENGTH and not value.startswith("//"):
                printer.line(key.strip(), value.strip())
            else:
                printer.line("", line)

