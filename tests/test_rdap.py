from ipaddress import ip_address
import logging

import httpx
import pytest

from domainscope.exceptions import WhoisError, WhoisNotFoundError, WhoisTimeoutError, RdapUnsupportedError
from domainscope.helpers.http import make_client
from domainscope.helpers.rdap import RdapClient, find_entity, vcard
from tests.rdap_fakes import transport, EXAMPLE_COM


def rdap(handler_transport=None) -> RdapClient:
    return RdapClient(make_client(handler_transport or transport()))


def test_domain_uses_https_server_for_the_tld():
    url, record = rdap().domain("example.com")
    assert url == "https://rdap.example-registry.test/v1/domain/example.com"
    assert record["ldhName"] == "EXAMPLE.COM"


def test_unregistered_domain_is_not_found():
    with pytest.raises(WhoisNotFoundError):
        rdap().domain("nope.com")


def test_tld_without_rdap():
    with pytest.raises(RdapUnsupportedError, match=r"\.bg"):
        rdap().domain("example.bg")


def recording_rdap(seen: list) -> RdapClient:
    """An RdapClient on the fake transport that also records every URL requested."""
    def handler(request):
        seen.append(str(request.url))
        return transport().handle_request(request)
    return rdap(httpx.MockTransport(handler))


def test_ip_picks_most_specific_range():
    url, record = rdap().ip(ip_address("192.0.2.1"))  # inside both the /8 and the /24
    assert url == "https://rdap.small-rir.test/ip/192.0.2.1"
    assert record["name"] == "TEST-NET-1"


def test_ipv6_uses_the_ipv6_list():
    seen = []
    with pytest.raises(WhoisNotFoundError):
        recording_rdap(seen).ip(ip_address("2001:db8::1"))
    assert seen == ["https://data.iana.org/rdap/ipv6.json", "https://rdap.small-rir.test/ip/2001:db8::1"]


def test_ip_outside_every_range():
    with pytest.raises(RdapUnsupportedError):
        rdap().ip(ip_address("10.0.0.1"))


def test_bootstrap_fetched_once_per_client():
    seen = []
    client = recording_rdap(seen)
    client.domain("example.com")
    with pytest.raises(WhoisNotFoundError):
        client.domain("nope.com")
    assert seen.count("https://data.iana.org/rdap/dns.json") == 1


def test_timeout_is_translated_and_logged(caplog):
    def handler(request):
        raise httpx.ConnectTimeout("slow", request=request)

    with caplog.at_level(logging.ERROR), pytest.raises(WhoisTimeoutError):
        rdap(httpx.MockTransport(handler)).domain("example.com")
    assert "timed out" in caplog.text


def test_non_json_body_is_a_whois_error():
    def handler(request):
        return httpx.Response(200, text="<html>not rdap</html>")

    with pytest.raises(WhoisError):
        rdap(httpx.MockTransport(handler)).domain("example.com")


def test_entity_helpers_search_nested_entities():
    assert vcard(find_entity(EXAMPLE_COM, "registrar"), "fn") == "Example Registrar"
    assert vcard(find_entity(EXAMPLE_COM, "abuse"), "email") == "abuse@registrar.test"
    assert vcard(find_entity(EXAMPLE_COM, "registrant"), "fn") is None
