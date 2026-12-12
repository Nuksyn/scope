from unittest.mock import patch

import pytest

from domainscope.checks.dns import DnsResult
from domainscope.checks.http import HttpResult
from domainscope.checks.recon import ReconCheck, ReconResult, correlate
from domainscope.checks.ssl import SslResult
from domainscope.checks.whois import DomainWhoisResult
from domainscope.exceptions import DnsNxDomainError, HttpError, InvalidDomainError, SslConnectError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.resolver import RecordSet
from domainscope.helpers.target import Target

TARGET = Target.parse("example.com")
A_RECORD = RecordSet("A", 300, ("192.0.2.1",))


def results(whois_codes=(), dns_error=None, records=(A_RECORD,), ssl_error=None, trusted=True, http_error=None):
    """One result per check, built by hand: only the fields correlate() reads."""
    whois = DomainWhoisResult(TARGET, findings=[Finding(Severity.CRITICAL, code, "") for code in whois_codes])
    dns = DnsResult(TARGET, records=list(records), error=dns_error)
    ssl = SslResult(TARGET, 443, trusted=trusted, verify_error=None if trusted else "hostname mismatch",
                    error=ssl_error)
    http = HttpResult(TARGET, error=http_error)
    return whois, dns, ssl, http


def codes(findings):
    return [finding.code for finding in findings]


def test_healthy_site_has_no_correlation():
    assert correlate(*results()) == []


def test_hold_explains_nxdomain():
    found = correlate(*results(whois_codes=("DOMAIN_ON_HOLD",), dns_error=DnsNxDomainError("nx"), records=()))
    assert codes(found) == ["RECON_REGISTRATION_BLOCKS_SITE"]
    assert "DOMAIN_ON_HOLD" in found[0].message


def test_unregistered_explains_nxdomain():
    found = correlate(*results(whois_codes=("DOMAIN_AVAILABLE",), dns_error=DnsNxDomainError("nx"), records=()))
    assert codes(found) == ["RECON_REGISTRATION_BLOCKS_SITE"]


def test_hold_without_any_failure_is_left_to_whois():
    assert correlate(*results(whois_codes=("DOMAIN_ON_HOLD",))) == []


def test_no_address_records_explain_site_down():
    found = correlate(*results(records=(RecordSet("MX", 300, ("10 mx.example.com.",)),),
                               ssl_error=SslConnectError("x"), http_error=HttpError("x")))
    assert codes(found) == ["RECON_NO_ADDRESS"]


def test_untrusted_cert_explains_http_failure():
    found = correlate(*results(trusted=False, http_error=HttpError("certificate verify failed")))
    assert codes(found) == ["RECON_CERT_BREAKS_SITE"]
    assert "hostname mismatch" in found[0].message


def test_untrusted_cert_alone_is_left_to_ssl():
    assert correlate(*results(trusted=False)) == []


def test_rejects_ip():
    with pytest.raises(InvalidDomainError):
        ReconCheck("192.0.2.1")


@patch("domainscope.checks.recon.HttpCheck.run")
@patch("domainscope.checks.recon.SslCheck.run")
@patch("domainscope.checks.recon.DnsCheck.run")
@patch("domainscope.checks.recon.DomainWhoisCheck.run")
def test_run_collects_every_check_in_order(whois_run, dns_run, ssl_run, http_run):
    whois, dns, ssl, http = results(trusted=False, http_error=HttpError("x"))
    whois.findings.append(Finding(Severity.WARNING, "DOMAIN_EXPIRING", ""))
    whois_run.return_value, dns_run.return_value = whois, dns
    ssl_run.return_value, http_run.return_value = ssl, http

    result = ReconCheck("https://Example.com/").run()

    assert isinstance(result, ReconResult)
    assert (result.whois, result.dns, result.ssl, result.http) == (whois, dns, ssl, http)
    assert codes(result.all_findings()) == ["RECON_CERT_BREAKS_SITE", "DOMAIN_EXPIRING"]
