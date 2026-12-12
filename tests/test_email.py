from unittest.mock import patch

import dns.rdatatype
import pytest

from domainscope.checks.email import EmailCheck, Selector, load_selectors, WILDCARD_PROBE, _under
from domainscope.exceptions import DnsNxDomainError, DnsTimeoutError, InvalidDomainError
from domainscope.helpers.dnsbl import Blocklist, BlocklistResult, ListingStatus
from domainscope.helpers.resolver import RecordSet

GOOGLE = Selector("google", "Google Workspace", mx_suffixes=("google.com",), spf_includes=("_spf.google.com",))
M365 = Selector("selector1", "Microsoft 365", cname_suffixes=("onmicrosoft.com",))
MAILCHIMP = Selector("k1", "Mailchimp", cname_suffixes=("mcsv.net",))
SELECTORS = (GOOGLE, M365, MAILCHIMP)


def txt(*values: str) -> RecordSet:
    """TXT values as dig shows them: each one quoted."""
    return RecordSet("TXT", 300, tuple(f'"{value}"' for value in values))


BASE_ZONE = {
    ("example.com", "MX"): RecordSet("MX", 300, ("20 alt1.aspmx.l.google.com.", "10 aspmx.l.google.com.")),
    ("example.com", "TXT"): txt("v=spf1 include:_spf.google.com ~all", "google-site-verification=abc"),
    ("_spf.google.com", "TXT"): txt("v=spf1 include:_netblocks.google.com ~all"),
    ("_netblocks.google.com", "TXT"): txt("v=spf1 ip4:35.190.247.0/24 ~all"),
    ("_dmarc.example.com", "TXT"): txt("v=DMARC1; p=reject; rua=mailto:dmarc@example.com"),
    ("google._domainkey.example.com", "TXT"): txt("v=DKIM1; k=rsa; p=MIIBIjAN"),
    ("selector1._domainkey.example.com", "TXT"): txt("v=DKIM1; k=rsa; p=MIIBIjAN"),
    ("selector1._domainkey.example.com", "CNAME"): RecordSet(
        "CNAME", 300, ("selector1-example-com._domainkey.example.onmicrosoft.com.",)),
    ("aspmx.l.google.com", "A"): RecordSet("A", 300, ("192.0.2.25",)),
    ("alt1.aspmx.l.google.com", "A"): RecordSet("A", 300, ("192.0.2.26",)),
}


def run(changes: dict | None = None, listed: tuple[str, ...] = ()) -> object:
    """Run EmailCheck against BASE_ZONE + changes (a None value deletes a name), no network."""
    zone = {**BASE_ZONE, **(changes or {})}

    def lookup(self, name, rdtype, missing_ok=False):
        answer = zone.get((str(name), dns.rdatatype.to_text(rdtype)))
        if isinstance(answer, Exception):
            raise answer
        # like real DNS: a name with no records of any type doesn't exist (NXDOMAIN)
        name_exists = any(key[0] == str(name) for key in zone if zone[key])
        if answer is None and not missing_ok and not name_exists:
            raise DnsNxDomainError(f"{name} does not exist")
        return answer

    def check(self, ips):
        return tuple(BlocklistResult(ip, Blocklist("Test BL", "bl.test"),
                                     ListingStatus.LISTED if ip in listed else ListingStatus.NOT_LISTED)
                     for ip in ips)

    with patch("domainscope.helpers.resolver.DnsResolver.lookup", lookup), \
            patch("domainscope.helpers.dnsbl.BlocklistChecker.check", check):
        return EmailCheck("example.com", selectors=SELECTORS).run()


def codes(result) -> list[str]:
    return [finding.code for finding in result.findings]


def test_healthy_domain():
    result = run()

    assert result.mx == ((10, "aspmx.l.google.com"), (20, "alt1.aspmx.l.google.com"))
    assert result.spf.lookups == 2  # include:_spf.google.com + its include:_netblocks.google.com
    assert result.spf.includes == ("_spf.google.com",) and result.spf.all_term == "~all"
    assert result.dmarc.tags["p"] == "reject"
    assert [(key.selector, key.confidence) for key in result.dkim] == [
        ("google", "consistent"), ("selector1", "confirmed")]
    assert [listing.ip for listing in result.blocklists] == ["192.0.2.25", "192.0.2.26"]
    assert result.findings == []


def test_txt_value_split_into_pieces_is_joined():
    result = run({("example.com", "TXT"): RecordSet("TXT", 300, ('"v=spf1 include:_spf.google.com" " -all"',))})
    assert result.spf.record == "v=spf1 include:_spf.google.com -all"


@pytest.mark.parametrize("spf, expected", [
    (None, ["EMAIL_SPF_MISSING"]),
    ("v=spf1 +all", ["EMAIL_SPF_ALLOWS_ALL"]),
    ("v=spf1 a mx", ["EMAIL_SPF_WEAK"]),
    ("v=spf1 a ?all", ["EMAIL_SPF_WEAK"]),
    ("v=spf1 redirect=_spf.google.com", []),
    ("v=spf1 include:gone.example ~all", ["EMAIL_SPF_BROKEN_INCLUDE"]),
    ("v=spf1 " + " ".join(f"a:h{i}.example.com" for i in range(11)) + " -all", ["EMAIL_SPF_TOO_MANY_LOOKUPS"]),
])
def test_spf_findings(spf, expected):
    record = txt(spf) if spf else txt("google-site-verification=abc")
    assert codes(run({("example.com", "TXT"): record})) == expected


def test_two_spf_records():
    assert codes(run({("example.com", "TXT"): txt("v=spf1 -all", "v=spf1 mx -all")})) == ["EMAIL_SPF_MULTIPLE"]


def test_spf_include_loop_is_counted_once():
    result = run({("_netblocks.google.com", "TXT"): txt("v=spf1 include:_spf.google.com ~all")})
    assert result.spf.lookups == 3


@pytest.mark.parametrize("dmarc, expected", [
    (None, ["EMAIL_DMARC_MISSING"]),
    ("v=DMARC1; p=none", ["EMAIL_DMARC_MONITOR_ONLY"]),
    ("v=DMARC1; rua=mailto:x@example.com", ["EMAIL_DMARC_INVALID"]),
])
def test_dmarc_findings(dmarc, expected):
    assert codes(run({("_dmarc.example.com", "TXT"): txt(dmarc) if dmarc else None})) == expected


def test_no_dkim_at_known_selectors():
    result = run({("google._domainkey.example.com", "TXT"): None, ("selector1._domainkey.example.com", "TXT"): None})
    assert result.dkim == () and codes(result) == ["EMAIL_DKIM_NOT_FOUND"]


def test_wildcard_revoked_dkim_is_not_reported_as_keys():
    wildcard = txt("v=DKIM1; p=")
    changes = {(f"{name}._domainkey.example.com", "TXT"): wildcard
               for name in (WILDCARD_PROBE, "google", "selector1", "k1")}
    result = run(changes)
    assert result.dkim == ()
    assert codes(result) == ["EMAIL_DKIM_WILDCARD_REVOKED"]


def test_revoked_key_and_name_only_confidence():
    result = run({("k1._domainkey.example.com", "TXT"): txt("v=DKIM1; p=")})
    k1 = next(key for key in result.dkim if key.selector == "k1")
    assert (k1.revoked, k1.confidence) == (True, "name only")


def test_null_mx():
    result = run({("example.com", "MX"): RecordSet("MX", 300, ("0 .",))})
    assert "EMAIL_NULL_MX" in codes(result) and result.blocklists == ()


def test_no_mx():
    assert "EMAIL_NO_MX" in codes(run({("example.com", "MX"): None}))


def test_blocklisted_mail_server():
    result = run(listed=("192.0.2.25",))
    assert codes(result) == ["EMAIL_BLOCKLISTED"]
    assert "192.0.2.25" in result.findings[0].message


def test_nxdomain_stops_early():
    result = run({("example.com", "MX"): DnsNxDomainError("gone")})
    assert codes(result) == ["EMAIL_DOMAIN_NXDOMAIN"] and result.spf is None


def test_one_failed_part_does_not_hide_the_others():
    result = run({("_dmarc.example.com", "TXT"): DnsTimeoutError("timed out")})
    assert "DMARC" in result.failed
    assert codes(result) == ["EMAIL_LOOKUP_FAILED"]
    assert result.spf is not None and result.dkim  # the rest still ran


def test_ip_target_is_rejected():
    with pytest.raises(InvalidDomainError):
        EmailCheck("192.0.2.1")


def test_bundled_selector_file_loads():
    selectors = load_selectors()
    assert {"google", "selector1", "k1"} <= {selector.name for selector in selectors}
    assert all(isinstance(selector.cname_suffixes, tuple) for selector in selectors)


@pytest.mark.parametrize("name, suffix, expected", [
    ("x.onmicrosoft.com.", "onmicrosoft.com", True),   # trailing dot from DNS
    ("onmicrosoft.com", "onmicrosoft.com", True),
    ("xonmicrosoft.com", "onmicrosoft.com", False),     # not a subdomain
    ("DKIM.MCSV.NET", "mcsv.net", True),
])
def test_suffix_match_respects_dot_boundaries(name, suffix, expected):
    assert _under(name, suffix) is expected
