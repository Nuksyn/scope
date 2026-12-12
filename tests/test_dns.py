from types import SimpleNamespace
from unittest.mock import patch

import dns.exception
import dns.resolver
import dns.rdatatype
import dns.rrset
import pytest

from domainscope.checks.dns import DnsCheck, DEFAULT_TYPES, RecordSet
from domainscope.helpers.resolver import DnsResolver, PUBLIC_RESOLVERS, nameserver_for
from domainscope.exceptions import (
    InvalidDomainError,
    InvalidIpError,
    InvalidRecordTypeError,
    DnsError,
    DnsNxDomainError,
    DnsTimeoutError,
    DnsNoNameserversError,
)
from domainscope.helpers.findings import Severity
from domainscope.helpers.target import Target

# Fake zone: record type -> (ttl, values). Types not listed have no records (NoAnswer).
ZONE = {
    "A": (300, ["192.0.2.1", "192.0.2.2"]),
    "MX": (3600, ["10 mail.example.com."]),
    "TXT": (60, ['"v=spf1 -all"']),
}


def fake_resolve(name, rdtype):
    """Stands in for Resolver.resolve(): answers from ZONE like a real resolver would."""
    rtype = dns.rdatatype.to_text(rdtype)
    if rtype not in ZONE:
        raise dns.resolver.NoAnswer()
    ttl, values = ZONE[rtype]
    rrset = dns.rrset.from_text_list(name, ttl, "IN", rtype, values)
    return SimpleNamespace(rrset=rrset)  # the check only reads answer.rrset


@patch("dns.resolver.Resolver")
def test_run_returns_only_types_with_records(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    result = DnsCheck("example.com").run()

    assert [rs.rtype for rs in result.records] == ["A", "MX", "TXT"]
    assert result.records[0] == RecordSet("A", 300, ("192.0.2.1", "192.0.2.2"))
    assert result.error is None
    assert result.failed == {}
    assert result.findings == []


@patch("dns.resolver.Resolver")
def test_run_queries_every_default_type(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    DnsCheck("example.com").run()

    asked = [dns.rdatatype.to_text(call.args[1])
             for call in mock_resolver.return_value.resolve.call_args_list]
    assert asked == list(DEFAULT_TYPES)


@patch("dns.resolver.Resolver")
def test_run_accepts_lowercase_custom_types(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    result = DnsCheck("example.com").run(("mx",))

    assert [rs.rtype for rs in result.records] == ["MX"]


@patch("dns.resolver.Resolver")
def test_nxdomain_stops_and_adds_critical_finding(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    result = DnsCheck("nope.example").run()

    assert isinstance(result.error, DnsNxDomainError)
    assert result.records == []
    assert mock_resolver.return_value.resolve.call_count == 1  # no point asking for more types
    assert [f.code for f in result.findings] == ["DNS_NXDOMAIN"]
    assert result.findings[0].severity == Severity.CRITICAL


@pytest.mark.parametrize("dns_error, our_error", [
    (dns.resolver.LifetimeTimeout(timeout=5.0, errors={}), DnsTimeoutError),
    (dns.resolver.NoNameservers(), DnsNoNameserversError),
    (dns.resolver.YXDOMAIN(), DnsError),  # any other dnspython error -> our base DnsError
])
@patch("dns.resolver.Resolver")
def test_one_failed_type_does_not_stop_the_others(mock_resolver, dns_error, our_error):
    def resolve(name, rdtype):
        if dns.rdatatype.to_text(rdtype) == "MX":
            raise dns_error
        return fake_resolve(name, rdtype)

    mock_resolver.return_value.resolve.side_effect = resolve
    result = DnsCheck("example.com").run()

    assert isinstance(result.failed["MX"], our_error)
    assert [rs.rtype for rs in result.records] == ["A", "TXT"]
    assert result.error is None
    assert [f.code for f in result.findings] == ["DNS_LOOKUP_FAILED"]
    assert result.findings[0].severity == Severity.WARNING


@pytest.mark.parametrize("bad_type", ["AAAAA", "", "ANY", "AXFR"])
@patch("dns.resolver.Resolver")
def test_bad_record_type_raises_before_any_query(mock_resolver, bad_type):
    with pytest.raises(InvalidRecordTypeError):
        DnsCheck("example.com").run(("A", bad_type))
    mock_resolver.return_value.resolve.assert_not_called()


@patch("dns.resolver.Resolver")
def test_accepts_an_already_parsed_target(mock_resolver):
    target = Target.parse("https://Example.com/path")
    assert DnsCheck(target).target is target


@pytest.mark.parametrize("ip", ["192.0.2.1", "2001:db8::1"])
@patch("dns.resolver.Resolver")
def test_ip_target_is_rejected(mock_resolver, ip):
    with pytest.raises(InvalidDomainError):
        DnsCheck(ip)


@patch("dns.resolver.Resolver")
def test_missing_ok_turns_nxdomain_into_none_without_logging(mock_resolver, caplog):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    assert DnsResolver().lookup("nope._domainkey.example.com", dns.rdatatype.TXT, missing_ok=True) is None
    assert caplog.text == ""


# --propagation: each resolver IP gets its own fake answer.

def resolvers_answering(answers: dict):
    """A stand-in DnsResolver class: answers[ip] is a RecordSet, None (no records) or an exception."""
    class FakeResolver:
        def __init__(self, nameserver=None):
            self.answer = answers.get(nameserver, answers.get("default"))

        def lookup(self, name, rdtype):
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer
    return FakeResolver


OLD, NEW = RecordSet("A", 300, ("192.0.2.1",)), RecordSet("A", 300, ("192.0.2.2",))


def test_propagation_agreeing_resolvers():
    with patch("domainscope.checks.dns.DnsResolver", resolvers_answering({"default": NEW})):
        result = DnsCheck("example.com").propagation(("A",))
    assert [a.resolver for a in result.propagation] == list(PUBLIC_RESOLVERS)
    assert {a.summary for a in result.propagation} == {"192.0.2.2"} and result.findings == []


def test_propagation_disagreement_ignores_order_and_failures():
    reordered = RecordSet("A", 60, ("192.0.2.2", "192.0.2.1"))
    same = RecordSet("A", 300, ("192.0.2.1", "192.0.2.2"))
    with patch("domainscope.checks.dns.DnsResolver",
               resolvers_answering({"default": same, "8.8.8.8": reordered, "1.1.1.1": DnsTimeoutError("t")})):
        result = DnsCheck("example.com").propagation(("A",))
    assert result.findings == []  # same records, other order and TTL; a timeout isn't a different answer
    with patch("domainscope.checks.dns.DnsResolver",
               resolvers_answering({"default": NEW, "9.9.9.9": OLD, "208.67.222.222": DnsNxDomainError("nx")})):
        result = DnsCheck("example.com").propagation(("A",))
    assert [f.code for f in result.findings] == ["DNS_RESOLVERS_DISAGREE"]
    assert {a.resolver: a.summary for a in result.propagation}["OpenDNS"] == "NXDOMAIN"


@pytest.mark.parametrize("choice, expected", [
    ("", None), ("local", None), ("Google", "8.8.8.8"), ("OPENDNS", "208.67.222.222"),
    ("1.1.1.1", "1.1.1.1"), ("2606:4700:4700:0::1111", "2606:4700:4700::1111"),
])
def test_nameserver_for(choice, expected):
    assert nameserver_for(choice) == expected


def test_nameserver_for_rejects_junk():
    with pytest.raises(InvalidIpError, match="google, cloudflare, quad9, opendns"):
        nameserver_for("8.8.8")
