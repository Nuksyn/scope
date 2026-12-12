from domainscope.checks.port import PortResult, PortStatus, PortState
from domainscope.helpers.printer import Printer, Status
from domainscope.render.findings import render_findings

STATE_STATUS = {
    PortState.OPEN: Status.OK,
    PortState.CLOSED: Status.ABSENT,
    PortState.FILTERED: Status.ABSENT,  # normal behind a firewall: not a warning
}

# Only for the label, so the user sees what usually runs there (the port may serve anything).
SERVICES = {
    21: "ftp", 22: "ssh", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 143: "imap", 443: "https",
    465: "smtps", 587: "submission", 853: "dns-over-tls", 990: "ftps", 993: "imaps", 995: "pop3s",
    1433: "mssql", 2077: "cpanel-webdisk", 2078: "cpanel-webdisk-ssl", 2082: "cpanel", 2083: "cpanel-ssl",
    2086: "whm", 2087: "whm-ssl", 2095: "cpanel-webmail", 2096: "cpanel-webmail-ssl",
    2222: "directadmin / ssh-alt", 2525: "smtp-alt", 3306: "mysql", 3389: "rdp", 4190: "sieve",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt / plesk",
    8447: "plesk-updates", 8880: "plesk-http", 27017: "mongodb",
}


def render_port(result: PortResult, printer: Printer,
                verbosity: int = 0, show_findings: bool = True) -> None:
    """Print a PortResult: findings, then the tested IP and one row per port."""
    render_findings(printer, result.findings, show_findings)
    if result.error is not None:
        return

    with printer.section("Ports"):
        if result.host and result.host != result.target.host:
            printer.line("Mail server", result.host)  # use_mx: the MX host, not the domain, was tested
        printer.line("IP", result.ip)
        for port in result.ports:
            printer.line(_label(port.port), _value(port, verbosity), status=STATE_STATUS[port.state])
        printer.line("Summary", _summary(result), status=Status.INFO)


def _summary(result: PortResult) -> str:
    """'2 open, 1 closed, 2 filtered' (states with no ports left out)."""
    counts = [(sum(port.state is state for port in result.ports), state.value) for state in PortState]
    return ", ".join(f"{count} {name}" for count, name in counts if count)


def _label(port: int) -> str:
    """'443 (https)', or just '12345' for ports not in SERVICES."""
    service = SERVICES.get(port)
    return f"{port} ({service})" if service else str(port)


def _value(port: PortStatus, verbosity: int) -> str:
    """'open: SSH-2.0-OpenSSH_9.6', 'closed', 'filtered (timed out)' with -v."""
    value = port.state.value
    if port.banner:
        value += f": {port.banner}"
    if verbosity >= 1 and port.reason:
        value += f" ({port.reason})"
    return value
