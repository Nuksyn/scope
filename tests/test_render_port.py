from domainscope.checks.port import PortResult, PortStatus, PortState
from domainscope.exceptions import PortLookupError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.printer import Printer, HEADER_LEAD
from domainscope.helpers.target import Target
from domainscope.render.port import render_port

TARGET = Target.parse("example.com")
PORTS = (
    PortStatus(22, PortState.OPEN, banner="SSH-2.0-OpenSSH_9.6"),
    PortStatus(443, PortState.OPEN),
    PortStatus(3306, PortState.CLOSED),
    PortStatus(12345, PortState.FILTERED, reason="timed out"),
)


def render(capsys, result, **options):
    """Render a result and return the printed lines, without Rich's trailing padding."""
    render_port(result, Printer(), **options)
    return capsys.readouterr().out.splitlines()


def test_ip_then_one_row_per_port(capsys):
    lines = render(capsys, PortResult(TARGET, ip="192.0.2.10", ports=PORTS))

    assert lines[0].startswith(HEADER_LEAD + "Ports")
    assert lines[1:7] == [
        "    IP           :: 192.0.2.10",
        "[+] 22 (ssh)     :: open: SSH-2.0-OpenSSH_9.6",
        "[+] 443 (https)  :: open",
        "[-] 3306 (mysql) :: closed",
        "[-] 12345        :: filtered",  # normal behind a firewall: no warning marker
        "[*] Summary      :: 2 open, 1 closed, 1 filtered",
    ]


def test_verbose_adds_the_filtered_reason(capsys):
    lines = render(capsys, PortResult(TARGET, ip="192.0.2.10", ports=PORTS), verbosity=1)

    assert "[-] 12345        :: filtered (timed out)" in lines


def test_banner_markup_is_printed_as_text(capsys):
    ports = (PortStatus(21, PortState.OPEN, banner="220 [bold]hi[/bold]"),)
    lines = render(capsys, PortResult(TARGET, ip="192.0.2.10", ports=ports))

    assert "[+] 21 (ftp) :: open: 220 [bold]hi[/bold]" in lines


def test_failed_lookup_prints_only_findings(capsys):
    finding = Finding(Severity.WARNING, "PORT_LOOKUP_FAILED", "no such host")
    result = PortResult(TARGET, findings=[finding], error=PortLookupError("no such host"))
    lines = render(capsys, result)

    assert lines[1] == "[!] PORT_LOOKUP_FAILED :: no such host"
    assert not any("Ports" in line for line in lines)


def test_mail_server_shown_when_it_was_tested(capsys):
    result = PortResult(TARGET, host="mail.example.com", host_source="mail.<domain>", ip="192.0.2.25",
                        ports=(PortStatus(25, PortState.OPEN),))
    lines = render(capsys, result)
    assert lines[1].split() == ["Mail", "server", "::", "mail.example.com", "(from", "mail.<domain>)"]
