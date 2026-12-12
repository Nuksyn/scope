from datetime import datetime, timezone
from ipaddress import ip_address
import json

from domainscope.checks.dns import DnsResult, RecordSet
from domainscope.checks.ptr import PtrResult
from domainscope.checks.cloaking import PageView
from domainscope.checks.http import HttpResult
from domainscope.checks.whois import DomainWhoisResult
from domainscope.exceptions import DnsTimeoutError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.target import DomainTarget, IPTarget
from domainscope.render.json import render_json


def test_dns_result_as_json():
    result = DnsResult(
        DomainTarget("example.com"),
        records=[RecordSet("A", 300, ("1.2.3.4",))],
        failed={"MX": DnsTimeoutError("timed out")},
        findings=[Finding(Severity.WARNING, "DNS_LOOKUP_FAILED", "MX failed")],
    )
    assert json.loads(render_json(result)) == {
        "target": "example.com",
        "resolver": None,
        "records": [{"rtype": "A", "ttl": 300, "values": ["1.2.3.4"]}],
        "trace": [],
        "propagation": [],
        "dnssec": [],
        "failed": {"MX": "timed out"},
        "findings": [{"severity": "WARNING", "code": "DNS_LOOKUP_FAILED", "message": "MX failed"}],
        "error": None,
    }


def test_ip_target_is_a_plain_string():
    data = json.loads(render_json(PtrResult(IPTarget(ip_address("2001:db8::1")))))
    assert data["target"] == "2001:db8::1"


def test_dates_are_iso_8601():
    result = DomainWhoisResult(DomainTarget("example.com"), expires=datetime(2030, 1, 2, tzinfo=timezone.utc))
    assert json.loads(render_json(result))["expires"] == "2030-01-02T00:00:00+00:00"


def test_sets_become_sorted_lists():
    view = PageView("Googlebot", "https://example.com/", 200, link_domains=frozenset({"b.test", "a.test"}))
    data = json.loads(render_json(HttpResult(DomainTarget("example.com"), views=(view,))))
    assert data["views"][0]["link_domains"] == ["a.test", "b.test"]
