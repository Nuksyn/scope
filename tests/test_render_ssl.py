from domainscope.checks.ssl import SslResult, CertInfo
from domainscope.exceptions import SslTimeoutError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.printer import Printer
from domainscope.helpers.target import DomainTarget
from domainscope.render.ssl import render_ssl
from tests.cert_fakes import make_cert

TARGET = DomainTarget("example.com")
LEAF = CertInfo.from_der(make_cert(sans=tuple(f"n{i}.example.com" for i in range(7))))
INTERMEDIATE = CertInfo.from_der(make_cert(cn="Test Intermediate", issuer_cn="Test Root", sans=()))


def result(**changes) -> SslResult:
    fields = dict(ip="192.0.2.10", protocol="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384",
                  trusted=True, certificate=LEAF, chain=(INTERMEDIATE,))
    return SslResult(TARGET, 443, **{**fields, **changes})


def render(capsys, ssl_result, **options) -> list[str]:
    render_ssl(ssl_result, Printer(), **options)
    return capsys.readouterr().out.splitlines()


def test_trusted_certificate(capsys):
    lines = render(capsys, result())
    assert "[+] Trusted  :: yes" in lines
    assert "    Issuer   :: Test CA" in lines
    assert "    SAN      :: ... 2 more (-v shows all)" in lines
    assert "    Server   :: 192.0.2.10 port 443" in lines
    assert not any("Certificate Chain" in line for line in lines)


def test_verbose_shows_all_sans_and_chain(capsys):
    text = "\n".join(render(capsys, result(), verbosity=1))
    assert "n6.example.com" in text and "more (-v" not in text
    assert "Certificate Chain" in text
    assert "#1 :: Test Intermediate (issued by Test Root" in text


def test_untrusted_shows_reason(capsys):
    lines = render(capsys, result(trusted=False, verify_error="self-signed certificate"))
    assert "[x] Trusted  :: no (self-signed certificate)" in lines


def test_pinned_ip_is_marked(capsys):
    text = "\n".join(render(capsys, result(pinned=True)))
    assert "192.0.2.10 port 443 (pinned with --ip)" in text


def test_failed_connection_prints_only_findings(capsys):
    finding = Finding(Severity.WARNING, "SSL_CONNECT_FAILED", "timed out")
    text = "\n".join(render(capsys, SslResult(TARGET, 443, error=SslTimeoutError("x"), findings=[finding])))
    assert "SSL_CONNECT_FAILED" in text and "SSL Certificate" not in text


def test_starttls_and_pinned_notes(capsys):
    text = "\n".join(render(capsys, result(starttls=True, pinned=True)))
    assert "192.0.2.10 port 443 (STARTTLS, pinned with --ip)" in text
