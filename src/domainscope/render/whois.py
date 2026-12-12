from datetime import datetime, timezone

from domainscope.checks.whois import DomainWhoisResult, IpWhoisResult
from domainscope.helpers.printer import Printer, Status
from domainscope.render.findings import render_findings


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
        _optional(printer, "Registrar", result.registrar)
        _optional(printer, "Created", _day(result.created))
        if result.expires:
            printer.line("Expires", f"{_day(result.expires)} ({_days_left(result.expires)})")
        if verbosity >= 1:
            _optional(printer, "Updated", _day(result.updated))
        for status in result.statuses:
            printer.line("Status", status)
        for nameserver in result.nameservers:
            printer.line("Nameserver", nameserver)
        _optional(printer, "Abuse", result.abuse_email)
        if verbosity >= 1:
            printer.line("Source", result.source)


def render_ip_whois(result: IpWhoisResult, printer: Printer,
                    verbosity: int = 0, show_findings: bool = True) -> None:
    """Print an IpWhoisResult: findings, then who owns the IP's network, then its PTR."""
    render_findings(printer, result.findings, show_findings)
    with printer.section("IP Registration"):
        if result.error is None:
            _optional(printer, "Network", result.network)
            _optional(printer, "Name", result.name)
            _optional(printer, "Range", result.ip_range)
            _optional(printer, "Country", result.country)
            _optional(printer, "Organisation", result.organisation)
            _optional(printer, "Abuse", result.abuse_email)
            if verbosity >= 1:
                printer.line("Source", result.source)
        for name in result.ptr:  # shown even when RDAP failed: it's a separate lookup
            printer.line("PTR", name)
        if not result.ptr:
            printer.line("PTR", "none", status=Status.ABSENT)


def _render_raw(result: DomainWhoisResult, printer: Printer) -> None:
    """Classic WHOIS has no fixed format: show its 'key: value' lines as rows, skipping comments."""
    with printer.section(f"WHOIS ({result.source})"):
        for line in result.raw.splitlines():
            line = line.strip()
            if not line or line.startswith(("%", "#")):
                continue
            key, colon, value = line.partition(":")
            if colon and value.strip():
                printer.line(key.strip(), value.strip())
            else:
                printer.line("", line)


def _optional(printer: Printer, label: str, value: str | None) -> None:
    """A row only when there is a value (registries leave many fields out)."""
    if value:
        printer.line(label, value)


def _day(value: datetime | None) -> str | None:
    return f"{value:%Y-%m-%d}" if value else None


def _days_left(expires: datetime) -> str:
    days = (expires - datetime.now(timezone.utc)).days
    return f"in {days} days" if days >= 0 else f"{-days} days ago"
