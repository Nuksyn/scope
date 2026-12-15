from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from domainscope.checks.whois import DomainWhoisResult, IpWhoisResult
from domainscope.exceptions import WhoisTimeoutError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.printer import Printer
from domainscope.helpers.target import DomainTarget, IPTarget
from domainscope.render.whois import render_domain_whois, render_ip_whois

DOMAIN = DomainTarget("example.com")
IP = IPTarget(ip_address("192.0.2.1"))


def render(capsys, renderer, result, **options) -> list[str]:
    renderer(result, Printer(), **options)
    return capsys.readouterr().out.splitlines()


def registered(**changes) -> DomainWhoisResult:
    return DomainWhoisResult(
        DOMAIN, domain="example.com", source="https://rdap.test/domain/example.com", registered=True,
        statuses=("client transfer prohibited",), registrar="Example Registrar",
        created=datetime(1995, 8, 14, tzinfo=timezone.utc),
        expires=datetime.now(timezone.utc) + timedelta(days=100, hours=1),
        updated=datetime(2024, 1, 2, tzinfo=timezone.utc),
        nameservers=("a.iana-servers.net",), abuse_email="abuse@registrar.test", **changes)


def test_registered_domain(capsys):
    lines = render(capsys, render_domain_whois, registered())
    assert "[+] Registered :: yes" in lines
    assert "    Registrar  :: Example Registrar" in lines
    assert any(line.endswith("(in 100 days)") for line in lines)
    assert "    Nameserver :: a.iana-servers.net" in lines
    assert not any("Updated" in line or "Source" in line for line in lines)


def test_verbose_adds_every_event_and_source(capsys):
    events = (("registration", datetime(1995, 8, 14, 4, 0, tzinfo=timezone.utc)),
              ("last update of RDAP database", datetime(2026, 12, 14, 9, 30, tzinfo=timezone.utc)))
    lines = render(capsys, render_domain_whois, registered(events=events), verbosity=1)
    assert any(line.endswith("Registration                 :: 1995-08-14 04:00 UTC") for line in lines)
    assert any(line.endswith("Last update of rdap database :: 2026-12-14 09:30 UTC") for line in lines)
    assert any("https://rdap.test/domain/example.com" in line for line in lines)


def test_available_domain(capsys):
    finding = Finding(Severity.WARNING, "DOMAIN_AVAILABLE", "not registered")
    result = DomainWhoisResult(DOMAIN, domain="example.com", registered=False, findings=[finding])
    lines = render(capsys, render_domain_whois, result)
    assert "[!] DOMAIN_AVAILABLE :: not registered" in lines
    assert "[-] Registered :: no" in lines
    assert not any("Registrar" in line for line in lines)


def test_raw_whois_rows_skip_comments(capsys):
    raw = "% comment\nDOMAIN NAME: example.bg\n\nNAME SERVER INFORMATION:\nns1.example.bg\n"
    result = DomainWhoisResult(DOMAIN, domain="example.bg", source="whois.register.bg", raw=raw)
    lines = render(capsys, render_domain_whois, result)
    assert any("WHOIS (whois.register.bg)" in line for line in lines)
    assert " DOMAIN NAME :: example.bg" in lines
    assert "             :: NAME SERVER INFORMATION:" in lines  # no value after the colon: kept whole
    assert "             :: ns1.example.bg" in lines
    assert not any("comment" in line for line in lines)


def test_failed_domain_lookup_prints_only_findings(capsys):
    finding = Finding(Severity.WARNING, "WHOIS_LOOKUP_FAILED", "timed out")
    result = DomainWhoisResult(DOMAIN, error=WhoisTimeoutError("timed out"), findings=[finding])
    text = "\n".join(render(capsys, render_domain_whois, result))
    assert "WHOIS_LOOKUP_FAILED" in text and "Registration" not in text


def test_ip_whois(capsys):
    result = IpWhoisResult(IP, source="https://rdap.test/ip/192.0.2.1", network="NET-1", name="TEST-NET-1",
                           ip_range="192.0.2.0 - 192.0.2.255", organisation="Example Org", ptr=("host.example.",))
    lines = render(capsys, render_ip_whois, result)
    assert " Organisation :: Example Org" in lines
    assert " PTR          :: host.example." in lines


def test_ip_whois_failure_still_shows_ptr(capsys):
    finding = Finding(Severity.WARNING, "WHOIS_LOOKUP_FAILED", "no RDAP server")
    result = IpWhoisResult(IP, error=WhoisTimeoutError("x"), findings=[finding])
    lines = render(capsys, render_ip_whois, result)
    assert "[-] PTR :: none" in lines


def test_raw_whois_keeps_sentences_and_urls_whole(capsys):
    raw = ("Domain Name: example.ch\n"
           "By submitting a query you agree to the following terms: no bulk queries\n"
           "https://www.nic.ch/terms\n")
    result = DomainWhoisResult(DOMAIN, domain="example.ch", source="whois.nic.ch", raw=raw)
    lines = render(capsys, render_domain_whois, result)
    assert " Domain Name :: example.ch" in lines
    assert any(line.endswith(":: https://www.nic.ch/terms") for line in lines)
    assert not any(line.startswith(" https ") for line in lines)
    assert not any(line.startswith(" By submitting") for line in lines)  # the sentence isn't a label
