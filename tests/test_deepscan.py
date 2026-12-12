from unittest.mock import patch

import pytest

from domainscope.checks.deepscan import DeepScanCheck, DeepScanResult, PROPAGATION_TYPES
from domainscope.checks.dns import DnsResult
from domainscope.checks.email import EmailResult
from domainscope.checks.recon import ReconResult
from domainscope.exceptions import HttpError, InvalidDomainError, SslConnectError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.printer import Printer
from domainscope.render.deepscan import render_deepscan
from tests.test_recon import TARGET, results


def finding(code, severity=Severity.WARNING):
    return Finding(severity, code, f"{code} message")


def deep_result() -> DeepScanResult:
    parts = results(ssl_error=SslConnectError("refused"), http_error=HttpError("refused"))  # no cert, no page
    recon = ReconResult(TARGET, *parts, findings=[finding("RECON_ROOT", Severity.CRITICAL)])
    dnssec = DnsResult(TARGET, findings=[finding("DNSSEC_UNSIGNED", Severity.INFO)])
    propagation = DnsResult(TARGET, findings=[finding("DNS_RESOLVERS_DISAGREE", Severity.INFO)])
    email = EmailResult(TARGET, findings=[finding("EMAIL_SPF_MISSING")])
    return DeepScanResult(TARGET, recon, dnssec, propagation, email)


def test_findings_from_every_part_root_causes_first():
    assert [f.code for f in deep_result().findings] == [
        "RECON_ROOT", "DNSSEC_UNSIGNED", "DNS_RESOLVERS_DISAGREE", "EMAIL_SPF_MISSING"]


@patch("domainscope.checks.deepscan.EmailCheck.run")
@patch("domainscope.checks.deepscan.DnsCheck.propagation")
@patch("domainscope.checks.deepscan.DnsCheck.dnssec")
@patch("domainscope.checks.deepscan.ReconCheck.run")
def test_run_collects_every_part(recon_run, dnssec, propagation, email_run):
    expected = deep_result()
    recon_run.return_value, dnssec.return_value = expected.recon, expected.dnssec
    propagation.return_value, email_run.return_value = expected.propagation, expected.email

    result = DeepScanCheck("example.com").run()

    assert (result.recon, result.dnssec, result.propagation, result.email) == \
           (expected.recon, expected.dnssec, expected.propagation, expected.email)
    propagation.assert_called_once_with(PROPAGATION_TYPES)


def test_rejects_ip():
    with pytest.raises(InvalidDomainError):
        DeepScanCheck("192.0.2.1")


def test_render_one_findings_section(capsys):
    render_deepscan(deep_result(), Printer())
    out = capsys.readouterr().out
    assert out.count("Findings") == 1
    assert out.index("RECON_ROOT") < out.index("EMAIL_SPF_MISSING") < out.index("Registration")
