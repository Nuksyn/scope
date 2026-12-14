from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import dns.resolver
import httpx
import pytest

from domainscope.checks.whois import DomainWhoisCheck, IpWhoisCheck, _candidates
from domainscope.exceptions import InvalidDomainError, InvalidIpError, WhoisTimeoutError
from domainscope.helpers.http import make_client
from tests.rdap_fakes import transport, EXAMPLE_COM, RECORDS

DOMAIN_URL = "https://rdap.example-registry.test/v1/domain/example.com"


def http(records=None) -> httpx.Client:
    return make_client(transport(records))


def with_changes(**changes) -> dict:
    """The fake example.com registry answer with some fields replaced."""
    return {DOMAIN_URL: {**EXAMPLE_COM, **changes}}


def expiring_in(days: int) -> list[dict]:
    date = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()
    return [{"eventAction": "expiration", "eventDate": date}]


def codes(result) -> list[str]:
    return [finding.code for finding in result.findings]


def test_registered_domain():
    result = DomainWhoisCheck("example.com", http=http()).run()

    assert result.registered is True
    assert result.source == DOMAIN_URL
    assert result.registrar == "Example Registrar"
    assert result.abuse_email == "abuse@registrar.test"
    assert result.created == datetime(1995, 8, 14, 4, tzinfo=timezone.utc)
    assert [action for action, _ in result.events] == ["registration", "expiration"]
    assert result.nameservers == ("a.iana-servers.net", "b.iana-servers.net")
    assert result.findings == []


def test_subdomain_falls_back_to_registered_parent():
    result = DomainWhoisCheck("www.example.com", http=http()).run()
    assert (result.domain, result.registered) == ("example.com", True)


def test_unregistered_domain_is_available():
    result = DomainWhoisCheck("nope.com", http=http()).run()
    assert (result.domain, result.registered) == ("nope.com", False)
    assert codes(result) == ["DOMAIN_AVAILABLE"]


@pytest.mark.parametrize("statuses, expected", [
    (["client hold", "server hold"], ["DOMAIN_ON_HOLD"]),  # one finding, not two
    (["redemption period", "pending delete"], ["DOMAIN_IN_REDEMPTION", "DOMAIN_PENDING_DELETE"]),
    (["client transfer prohibited"], []),
])
def test_status_findings(statuses, expected):
    result = DomainWhoisCheck("example.com", http=http(with_changes(status=statuses))).run()
    assert codes(result) == expected


@pytest.mark.parametrize("days, warn_days, expected", [
    (-3, 30, ["DOMAIN_EXPIRED"]),
    (10, 30, ["DOMAIN_EXPIRING"]),
    (10, 5, []),
    (100, 30, []),
])
def test_expiry_findings(days, warn_days, expected):
    records = with_changes(events=expiring_in(days))
    result = DomainWhoisCheck("example.com", warn_days=warn_days, http=http(records)).run()
    assert codes(result) == expected


def test_naive_date_is_treated_as_utc():
    events = [{"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00"}]
    result = DomainWhoisCheck("example.com", http=http(with_changes(events=events))).run()
    assert result.expires.tzinfo == timezone.utc


@patch("domainscope.checks.whois.WhoisClient")
def test_tld_without_rdap_uses_classic_whois(mock_whois):
    mock_whois.return_value.lookup.return_value = ("whois.register.bg", "DOMAIN NAME: example.bg\n")
    result = DomainWhoisCheck("www.example.bg", http=http()).run()

    mock_whois.return_value.lookup.assert_called_once_with("example.bg")
    assert result.source == "whois.register.bg"
    assert result.registered is None
    assert "DOMAIN NAME" in result.raw


def test_lookup_failure_becomes_error_and_finding():
    def handler(request):
        raise httpx.ReadTimeout("slow", request=request)

    result = DomainWhoisCheck("example.com", http=make_client(httpx.MockTransport(handler))).run()
    assert isinstance(result.error, WhoisTimeoutError)
    assert codes(result) == ["WHOIS_LOOKUP_FAILED"]


@pytest.mark.parametrize("name, expected", [
    ("example.com", ["example.com"]),
    ("a.b.example.co.uk", ["a.b.example.co.uk", "b.example.co.uk", "example.co.uk"]),  # never "co.uk"
    ("example.co.uk", ["example.co.uk"]),
    ("www.example.uk", ["www.example.uk", "example.uk"]),
])
def test_candidates(name, expected):
    assert _candidates(name) == expected


@patch("dns.resolver.Resolver")
def test_ip_whois(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    result = IpWhoisCheck("192.0.2.1", http=http()).run()

    assert result.source == "https://rdap.small-rir.test/ip/192.0.2.1"
    assert (result.name, result.ip_range, result.country) == ("TEST-NET-1", "192.0.2.0 - 192.0.2.255", "US")
    assert (result.organisation, result.abuse_email) == ("Example Org", "abuse@org.test")
    assert result.ptr == ()
    assert result.findings == []


@patch("dns.resolver.Resolver")
def test_ip_whois_failure(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    result = IpWhoisCheck("10.0.0.1", http=http()).run()  # in no RDAP range
    assert codes(result) == ["WHOIS_LOOKUP_FAILED"]


@pytest.mark.parametrize("check, wrong_input, error", [
    (DomainWhoisCheck, "1.1.1.1", InvalidDomainError),
    (IpWhoisCheck, "example.com", InvalidIpError),
])
def test_wrong_target_kind(check, wrong_input, error):
    with pytest.raises(error):
        check(wrong_input)


def test_org_rejecting_a_subdomain_falls_back_to_parent():
    org = "https://rdap.example-registry.test/v1/domain/"
    result = DomainWhoisCheck("www.example.org", http=http({f"{org}www.example.org": 400,
                                                             f"{org}example.org": EXAMPLE_COM})).run()
    assert (result.domain, result.registered) == ("example.org", True)


def test_rejected_registered_name_is_a_failure_not_available():
    org = "https://rdap.example-registry.test/v1/domain/"
    result = DomainWhoisCheck("example.org", http=http({f"{org}example.org": 400})).run()
    assert codes(result) == ["WHOIS_LOOKUP_FAILED"] and result.registered is None
