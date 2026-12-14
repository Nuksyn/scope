"""DNSSEC chain checks against a fake signed tree (root -> com. -> example.com.), signed with real keys."""
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ed25519
import dns.dnssec
import dns.message
import dns.rdatatype
import dns.rrset
import pytest

from domainscope.checks.dns import DnsCheck
from domainscope.exceptions import DnsError
from domainscope.helpers.dnssec import DnssecChain, SECURE, INSECURE, BOGUS
from tests.test_dns import fake_resolve
from domainscope.helpers.trace import TraceStep

STEPS = [TraceStep(".", "root.test.", "192.0.2.1", 1, "NOERROR", referral="com."),
         TraceStep("com.", "tld.test.", "192.0.2.2", 1, "NOERROR", referral="example.com."),
         TraceStep("example.com.", "ns.test.", "192.0.2.3", 1, "NOERROR")]
SERVER_OF = {step.zone: step.ip for step in STEPS}
PARENT_OF = {"com.": ".", "example.com.": "com."}


class Zone:
    """A zone with its own signing key: its DNSKEY set, and the DS its parent publishes for it."""
    def __init__(self, name):
        self.name, self.private = name, ed25519.Ed25519PrivateKey.generate()
        self.dnskey = dns.dnssec.make_dnskey(self.private.public_key(), dns.dnssec.Algorithm.ED25519, flags=257)
        self.keys = dns.rrset.from_rdata(name, 3600, self.dnskey)
        self.ds = dns.rrset.from_rdata(name, 3600, dns.dnssec.make_ds(name, self.dnskey, "SHA256"))

    def sign(self, rrset):
        sig = dns.dnssec.sign(rrset, self.private, dns.name.from_text(self.name), self.dnskey, lifetime=3600)
        return dns.rrset.from_rdata(rrset.name, 3600, sig)


def world(**broken):
    """Fake nameservers for the tree. broken: missing_ds / missing_keys / wrong_ds / unsigned_keys = zone name."""
    zones = {name: Zone(name) for name in (".", "com.", "example.com.")}

    def answer(query, ip, timeout):
        qname, rdtype = query.question[0].name.to_text(), query.question[0].rdtype
        response = dns.message.make_response(query)
        zone = zones[qname]
        if rdtype == dns.rdatatype.DNSKEY and ip == SERVER_OF[qname] and broken.get("missing_keys") != qname:
            response.answer.append(zone.keys)
            if broken.get("unsigned_keys") != qname:
                response.answer.append(zone.sign(zone.keys))
        if rdtype == dns.rdatatype.DS and ip == SERVER_OF[PARENT_OF[qname]] and broken.get("missing_ds") != qname:
            ds = Zone(qname).ds if broken.get("wrong_ds") == qname else zone.ds  # a DS for some other key
            response.answer += [ds, zones[PARENT_OF[qname]].sign(ds)]
        return dns.message.from_wire(response.to_wire()), False  # parsed like a real answer
    return zones, answer


class FakeTracer:
    def trace(self, name, rdtype):
        return STEPS


def check(**broken):
    zones, answer = world(**broken)
    with patch("domainscope.helpers.dnssec.ROOT_ANCHORS", zones["."].ds), \
            patch("dns.query.udp_with_fallback", side_effect=answer):
        return DnssecChain(FakeTracer()).check("www.example.com")


def statuses(links):
    return [(link.zone, link.status) for link in links]


def test_fully_signed_chain_is_secure():
    links = check()
    assert statuses(links) == [(".", SECURE), ("com.", SECURE), ("example.com.", SECURE)]
    assert links[-1].keys[0].endswith("KSK alg 15")


def test_no_ds_means_unsigned_and_stops():
    assert statuses(check(missing_ds="example.com.")) == [(".", SECURE), ("com.", SECURE), ("example.com.", INSECURE)]


@pytest.mark.parametrize("broken, problem", [
    ({"missing_keys": "example.com."}, "no DNSKEY"),
    ({"wrong_ds": "example.com."}, "no DNSKEY matches"),
    ({"unsigned_keys": "com."}, "not signed"),
])
def test_broken_links_are_bogus_and_stop_the_chain(broken, problem):
    links = check(**broken)
    assert links[-1].status == BOGUS and problem in links[-1].problem
    assert all(link.status == SECURE for link in links[:-1])


def test_dns_check_findings():
    zones, answer = world(wrong_ds="example.com.")
    with patch("domainscope.helpers.dnssec.ROOT_ANCHORS", zones["."].ds), \
            patch("dns.query.udp_with_fallback", side_effect=answer), \
            patch("domainscope.checks.dns.DnsTracer", lambda resolver: FakeTracer()):
        result = DnsCheck("www.example.com").dnssec()
    assert [f.code for f in result.findings] == ["DNSSEC_BROKEN"]


def test_unreachable_server_is_a_failed_check():
    with patch("domainscope.checks.dns.DnsTracer", lambda resolver: FakeTracer()), \
            patch("dns.query.udp_with_fallback", side_effect=OSError("network unreachable")):
        result = DnsCheck("example.com").dnssec()
    assert [f.code for f in result.findings] == ["DNSSEC_CHECK_FAILED"] and isinstance(result.error, DnsError)


def test_run_with_dnssec_keeps_records_and_adds_the_chain():
    zones, answer = world(wrong_ds="example.com.")
    with patch("domainscope.helpers.dnssec.ROOT_ANCHORS", zones["."].ds), \
            patch("dns.query.udp_with_fallback", side_effect=answer), \
            patch("domainscope.checks.dns.DnsTracer", lambda resolver: FakeTracer()), \
            patch("dns.resolver.Resolver") as mock_resolver:
        mock_resolver.return_value.resolve.side_effect = fake_resolve
        result = DnsCheck("www.example.com").run(("A",), dnssec=True)
    assert result.records[0].rtype == "A" and result.error is None  # a broken chain doesn't hide the records
    assert result.dnssec[-1].status == BOGUS and [f.code for f in result.findings] == ["DNSSEC_BROKEN"]
