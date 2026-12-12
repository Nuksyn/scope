from domainscope.checks.recon import ReconResult
from domainscope.exceptions import HttpError, SslConnectError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.printer import Printer
from domainscope.render.recon import render_recon
from tests.test_recon import TARGET, results


def recon_result() -> ReconResult:
    whois, dns, ssl, http = results(ssl_error=SslConnectError("refused"), http_error=HttpError("refused"))
    whois.domain, whois.registered = "example.com", True
    ssl.findings.append(Finding(Severity.WARNING, "SSL_CONNECT_FAILED", "No TLS connection."))
    http.findings.append(Finding(Severity.WARNING, "HTTP_FAILED", "Request failed."))
    root = [Finding(Severity.CRITICAL, "RECON_ROOT", "The root cause.")]
    return ReconResult(TARGET, whois, dns, ssl, http, root)


def render(capsys, **options) -> str:
    render_recon(recon_result(), Printer(), **options)
    return capsys.readouterr().out


def test_one_findings_section_with_root_cause_first(capsys):
    out = render(capsys)
    assert out.count("Findings") == 1
    assert out.index("The root cause.") < out.index("No TLS connection.") < out.index("Request failed.")


def test_each_check_shows_its_data_after_findings(capsys):
    out = render(capsys)
    assert out.index("Findings") < out.index("Registration") < out.index("192.0.2.1")


def test_no_findings_hides_them_all(capsys):
    out = render(capsys, show_findings=False)
    assert "Findings" not in out and "RECON_ROOT" not in out and "Registration" in out
