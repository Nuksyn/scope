from types import SimpleNamespace
from unittest.mock import patch
import ipaddress

import dns.exception
import dns.rdatatype
import dns.resolver
import dns.rrset

from domainscope.helpers.dnsbl import (
    BlocklistChecker,
    Blocklist,
    ListingStatus,
    query_name,
)

ZEN = Blocklist("Spamhaus ZEN", "zen.spamhaus.org")
COP = Blocklist("SpamCop", "bl.spamcop.net")

# Fake DNS: (query name, record type) -> values. Any other name is NXDOMAIN (= not listed).
ANSWERS = {
    ("2.0.0.127.zen.spamhaus.org", "A"): ["127.0.0.2", "127.0.0.10"],
    ("2.0.0.127.zen.spamhaus.org", "TXT"): ['"Listed by SBL, see https://check.spamhaus.org/"'],
    ("2.0.0.127.bl.spamcop.net", "A"): ["127.0.0.2"],   # listed, but no TXT reason published
    ("9.9.9.9.zen.spamhaus.org", "A"): ["127.255.255.254"],  # Spamhaus: "you used a public resolver"
    ("8.8.8.8.zen.spamhaus.org", "A"): ["192.0.2.80"],       # not a 127.x answer at all
}


def fake_resolve(name, rdtype):
    """Stands in for Resolver.resolve(), answering from ANSWERS."""
    rtype = dns.rdatatype.to_text(rdtype)
    key = (str(name), rtype)
    if key not in ANSWERS:
        if rtype == "TXT":
            raise dns.resolver.NoAnswer()
        raise dns.resolver.NXDOMAIN()
    rrset = dns.rrset.from_text_list(name, 300, "IN", rtype, ANSWERS[key])
    return SimpleNamespace(rrset=rrset)  # the resolver only reads answer.rrset


def test_query_name_reverses_the_octets():
    assert query_name(ipaddress.ip_address("1.2.3.4"), "zen.spamhaus.org") == "4.3.2.1.zen.spamhaus.org"


@patch("dns.resolver.Resolver")
def test_listed_keeps_codes_and_txt_reason(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    (result,) = BlocklistChecker((ZEN,)).check(("127.0.0.2",))

    assert result.status == ListingStatus.LISTED
    assert result.codes == ("127.0.0.2", "127.0.0.10")
    assert result.reason == "Listed by SBL, see https://check.spamhaus.org/"
    assert result.error is None


@patch("dns.resolver.Resolver")
def test_listed_without_txt_has_no_reason(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    (result,) = BlocklistChecker((COP,)).check(("127.0.0.2",))

    assert result.status == ListingStatus.LISTED
    assert result.reason is None


@patch("dns.resolver.Resolver")
def test_nxdomain_is_not_listed_and_asks_no_txt(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    (result,) = BlocklistChecker((ZEN,)).check(("127.0.0.1",))

    assert result.status == ListingStatus.NOT_LISTED
    assert result.codes == ()
    assert mock_resolver.return_value.resolve.call_count == 1  # TXT is only asked when listed


@patch("dns.resolver.Resolver")
def test_nxdomain_is_not_written_to_the_error_log(mock_resolver, caplog):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    BlocklistChecker((ZEN,)).check(("127.0.0.1",))

    assert caplog.records == []


@patch("dns.resolver.Resolver")
def test_spamhaus_refusal_code_is_an_error_not_a_listing(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    (result,) = BlocklistChecker((ZEN,)).check(("9.9.9.9",))

    assert result.status == ListingStatus.ERROR
    assert result.codes == ("127.255.255.254",)
    assert "refused" in result.error


@patch("dns.resolver.Resolver")
def test_answer_outside_127_is_an_error(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    (result,) = BlocklistChecker((ZEN,)).check(("8.8.8.8",))

    assert result.status == ListingStatus.ERROR
    assert "192.0.2.80" in result.error


@patch("dns.resolver.Resolver")
def test_timeout_is_an_error(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = dns.exception.Timeout()
    (result,) = BlocklistChecker((ZEN,)).check(("192.0.2.1",))

    assert result.status == ListingStatus.ERROR
    assert "no resolver answered" in result.error


@patch("dns.resolver.Resolver")
def test_ipv6_is_not_checked_and_not_queried(mock_resolver):
    (result,) = BlocklistChecker((ZEN,)).check(("2001:db8::1",))

    assert result.status == ListingStatus.NOT_CHECKED
    mock_resolver.return_value.resolve.assert_not_called()


@patch("dns.resolver.Resolver")
def test_invalid_ip_is_an_error(mock_resolver):
    (result,) = BlocklistChecker((ZEN,)).check(("not-an-ip",))

    assert result.status == ListingStatus.ERROR
    mock_resolver.return_value.resolve.assert_not_called()


@patch("dns.resolver.Resolver")
def test_results_are_ordered_by_ip_then_list(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    results = BlocklistChecker((ZEN, COP)).check(("127.0.0.2", "127.0.0.1"))

    assert [(r.ip, r.blocklist.name) for r in results] == [
        ("127.0.0.2", "Spamhaus ZEN"), ("127.0.0.2", "SpamCop"),
        ("127.0.0.1", "Spamhaus ZEN"), ("127.0.0.1", "SpamCop"),
    ]
    assert [r.status for r in results] == [ListingStatus.LISTED, ListingStatus.LISTED,
                                           ListingStatus.NOT_LISTED, ListingStatus.NOT_LISTED]


def test_no_ips_gives_no_results():
    assert BlocklistChecker().check(()) == ()
