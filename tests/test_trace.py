from unittest.mock import patch

import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest

from domainscope.checks.dns import DnsCheck
from domainscope.exceptions import DnsError, DnsTimeoutError
from domainscope.helpers.resolver import RecordSet
from domainscope.helpers.trace import DnsTracer, ROOT_SERVERS

ROOT_IP = ROOT_SERVERS[0][1]


def referral(zone, nameservers, glue=None):
    """A server's 'not me, ask these' answer: NS for the next zone (+ glue A records)."""
    def answer(query):
        response = dns.message.make_response(query)
        response.authority.append(dns.rrset.from_text_list(zone, 3600, "IN", "NS", list(nameservers)))
        for name, ip in (glue or {}).items():
            response.additional.append(dns.rrset.from_text(name, 3600, "IN", "A", ip))
        return response
    return answer


def final(*records, rcode=dns.rcode.NOERROR):
    def answer(query):
        response = dns.message.make_response(query)
        response.set_rcode(rcode)
        for rtype, value in records:
            response.answer.append(dns.rrset.from_text(query.question[0].name, 300, "IN", rtype, value))
        return response
    return answer


# What each server IP answers: root -> com. -> example.com.
WORLD = {
    ROOT_IP: referral("com.", ["a.gtld.test."], {"a.gtld.test.": "192.0.2.10"}),
    "192.0.2.10": referral("example.com.", ["ns1.example.com."], {"ns1.example.com.": "192.0.2.20"}),
    "192.0.2.20": final(("A", "192.0.2.80")),
}


def fake_udp(world):
    def udp(query, ip, timeout):
        answer = world[ip]
        if isinstance(answer, Exception):
            raise answer
        return answer(query)
    return udp


def trace(world, name="www.example.com", resolver=None):
    with patch("dns.query.udp", side_effect=fake_udp(world)):
        return DnsTracer(resolver).trace(name, dns.rdatatype.A)


def test_follows_referrals_to_the_answer():
    steps = trace(WORLD)
    assert [(s.zone, s.ip, s.referral) for s in steps] == [
        (".", ROOT_IP, "com."), ("com.", "192.0.2.10", "example.com."), ("example.com.", "192.0.2.20", None)]
    assert steps[-1].answer == ("A 192.0.2.80",)
    assert steps[-1].server == "ns1.example.com."


def test_nxdomain_ends_the_trace():
    world = {**WORLD, "192.0.2.10": final(rcode=dns.rcode.NXDOMAIN)}
    steps = trace(world)
    assert (len(steps), steps[-1].rcode) == (2, "NXDOMAIN")


def test_nameserver_without_glue_is_looked_up():
    class Resolver:
        def lookup(self, name, rdtype):
            return RecordSet("A", 300, ("192.0.2.10",)) if name == "a.gtld.test." else None
    world = {**WORLD, ROOT_IP: referral("com.", ["a.gtld.test."])}  # no glue
    assert trace(world, resolver=Resolver())[1].ip == "192.0.2.10"


def test_dead_server_falls_back_to_the_next_one():
    world = {**WORLD,
             "192.0.2.10": referral("example.com.", ["ns1.example.com.", "ns2.example.com."],
                                    {"ns1.example.com.": "192.0.2.21", "ns2.example.com.": "192.0.2.20"}),
             "192.0.2.21": dns.exception.Timeout()}
    assert trace(world)[-1].server == "ns2.example.com."


def test_every_server_timing_out_is_a_timeout_error():
    with pytest.raises(DnsTimeoutError):
        trace({**WORLD, "192.0.2.10": dns.exception.Timeout()})


def test_referral_loop_stops():
    world = {**WORLD,  # two servers that keep handing the name to each other
             "192.0.2.10": referral("a.example.com.", ["ns.a.test."], {"ns.a.test.": "192.0.2.11"}),
             "192.0.2.11": referral("b.example.com.", ["ns.b.test."], {"ns.b.test.": "192.0.2.10"})}
    with pytest.raises(DnsError, match="referral"):
        trace(world)


def test_dns_check_trace_result():
    with patch("dns.query.udp", side_effect=fake_udp({**WORLD, "192.0.2.10": final(rcode=dns.rcode.NXDOMAIN)})):
        result = DnsCheck("www.example.com").trace("A")
    assert [f.code for f in result.findings] == ["DNS_NXDOMAIN"]
    with patch("dns.query.udp", side_effect=fake_udp({**WORLD, "192.0.2.10": dns.exception.Timeout()})):
        result = DnsCheck("www.example.com").trace("A")
    assert [f.code for f in result.findings] == ["DNS_TRACE_FAILED"] and result.trace == ()
