from domainscope.checks.email import EmailResult, Spf, Dmarc, DkimKey
from domainscope.exceptions import DnsNxDomainError
from domainscope.helpers.dnsbl import Blocklist, BlocklistResult, ListingStatus
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.printer import Printer
from domainscope.helpers.target import DomainTarget
from domainscope.render.email import render_email

TARGET = DomainTarget("example.com")
ZEN, SPAMCOP = Blocklist("Spamhaus ZEN", "zen.spamhaus.org"), Blocklist("SpamCop", "bl.spamcop.net")


def result(**changes) -> EmailResult:
    fields = dict(
        mx=((10, "mx.example.com"),),
        spf=Spf("v=spf1 include:_spf.google.com -all", 2, ("_spf.google.com",), (), "-all"),
        dmarc=Dmarc("v=DMARC1; p=reject; rua=mailto:d@example.com", {"v": "DMARC1", "p": "reject", "rua": "mailto:d@example.com"}),
        dkim=(DkimKey("google", "Google Workspace", "consistent"),
              DkimKey("selector1", "Microsoft 365", "confirmed", cname="s1.example.onmicrosoft.com")),
        selectors_tried=12,
        blocklists=(BlocklistResult("192.0.2.25", ZEN, ListingStatus.NOT_LISTED),
                    BlocklistResult("192.0.2.25", SPAMCOP, ListingStatus.NOT_LISTED)),
    )
    return EmailResult(TARGET, **{**fields, **changes})


def render(capsys, email_result, **options) -> list[str]:
    render_email(email_result, Printer(), **options)
    return capsys.readouterr().out.splitlines()


def test_healthy_setup(capsys):
    lines = render(capsys, result())
    assert " MX :: 10 mx.example.com" in lines
    assert "[+] Lookups :: 2 of 10" in lines
    assert "[+] Policy     :: reject" in lines
    assert "[+] selector1 :: Microsoft 365 (confirmed)" in lines
    assert "[+] Checked :: 1 MX IP(s) on 2 lists: 0 listing(s)" in lines
    assert not any("SpamCop" in line or "Include" in line for line in lines)


def test_verbose_adds_includes_cname_and_clean_lists(capsys):
    text = "\n".join(render(capsys, result(), verbosity=1))
    assert "Include :: _spf.google.com" in text
    assert "-> s1.example.onmicrosoft.com" in text
    assert "SpamCop      :: 192.0.2.25 not listed" in text


def test_problems_get_markers(capsys):
    lines = render(capsys, result(
        spf=Spf("v=spf1 ...", 12, (), ("gone.example",), "~all"),
        dmarc=Dmarc("v=DMARC1; p=none", {"v": "DMARC1", "p": "none"}),
        dkim=(DkimKey("k1", "Mailchimp", "name only", revoked=True),),
        blocklists=(BlocklistResult("192.0.2.25", ZEN, ListingStatus.LISTED, ("127.0.0.2",), reason="spam source"),
                    BlocklistResult("192.0.2.25", SPAMCOP, ListingStatus.ERROR, error="timed out")),
    ))
    assert "[x] Lookups        :: 12 of 10" in lines
    assert "[x] Broken include :: gone.example" in lines
    assert "[!] Policy :: none" in lines
    assert "[!] k1 :: Mailchimp (name only), revoked" in lines
    assert "[x] Spamhaus ZEN :: 192.0.2.25 listed: spam source" in lines
    assert "[!] SpamCop      :: 192.0.2.25 not checked: timed out" in lines


def test_missing_records(capsys):
    lines = render(capsys, result(mx=(), spf=None, dmarc=None, dkim=(), blocklists=()))
    assert "[-] MX :: none" in lines
    assert "[-] Keys :: none at the 12 known selectors" in lines
    assert not any("Blocklists" in line for line in lines)


def test_nxdomain_prints_only_findings(capsys):
    finding = Finding(Severity.CRITICAL, "EMAIL_DOMAIN_NXDOMAIN", "gone")
    text = "\n".join(render(capsys, EmailResult(TARGET, error=DnsNxDomainError("x"), findings=[finding])))
    assert "EMAIL_DOMAIN_NXDOMAIN" in text and "Mail Servers" not in text
