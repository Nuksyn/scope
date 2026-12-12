from ipaddress import ip_address

from domainscope.checks.ptr import PtrResult
from domainscope.exceptions import DnsTimeoutError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.printer import Printer, HEADER_LEAD
from domainscope.helpers.target import IPTarget
from domainscope.render.ptr import render_ptr

TARGET = IPTarget(ip_address("192.0.2.1"))


def render(capsys, result, **options):
    """Render a result and return the printed lines, without Rich's trailing padding."""
    render_ptr(result, Printer(), **options)
    return [line.rstrip() for line in capsys.readouterr().out.splitlines()]


def test_one_row_per_name(capsys):
    lines = render(capsys, PtrResult(TARGET, names=("a.example.net.", "b.example.net.")))

    assert lines[0].startswith(HEADER_LEAD + "Reverse DNS")
    assert lines[1:3] == [" PTR :: a.example.net.", " PTR :: b.example.net."]


def test_missing_ptr(capsys):
    finding = Finding(Severity.INFO, "PTR_MISSING", "no PTR")
    lines = render(capsys, PtrResult(TARGET, findings=[finding]))

    assert lines[1] == "[*] PTR_MISSING :: no PTR"
    assert "[-] PTR :: none" in lines


def test_failed_lookup_prints_only_findings(capsys):
    finding = Finding(Severity.WARNING, "PTR_LOOKUP_FAILED", "timed out")
    result = PtrResult(TARGET, findings=[finding], error=DnsTimeoutError("timed out"))
    lines = render(capsys, result)

    assert lines[1] == "[!] PTR_LOOKUP_FAILED :: timed out"
    assert not any("Reverse DNS" in line for line in lines)
