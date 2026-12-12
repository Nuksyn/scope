import httpx
import pytest

from domainscope.checks.cloaking import page_view, compare, GOOGLEBOT_UA, MOBILE_UA
from domainscope.checks.http import HttpCheck
from domainscope.helpers.http import make_client

CLEAN = """<html><body><p>Welcome to our bakery. Fresh bread daily.</p>
<a href="/menu">Menu</a> <a href="https://www.facebook.com/bakery">Facebook</a>
<input type="hidden" name="csrf" value="{token}"></body></html>"""

SPAMMY = CLEAN.replace("</body>", """<div style="display:none">Best online casino and cheap viagra:
<a href="https://spam-one.test/">1</a><a href="https://spam-two.test/">2</a>
<a href="https://spam-three.test/">3</a></div></body>""")


def test_page_view_extracts_link_domains_and_spam_words():
    view = page_view("Googlebot", "https://example.com/", 200, SPAMMY)
    assert view.link_domains == {"example.com", "facebook.com", "spam-one.test", "spam-two.test", "spam-three.test"}
    assert view.spam_words == {"casino", "viagra"}


def test_spam_word_already_on_the_normal_page_doesnt_count():
    casino_site = CLEAN.replace("bakery", "casino")  # a legitimate casino site mentions casinos
    baseline = page_view("Browser", "https://example.com/", 200, casino_site)
    other = page_view("Googlebot", "https://example.com/", 200, casino_site)
    assert not compare(baseline, other).suspicious


@pytest.mark.parametrize("other_url, other_html, suspicious", [
    ("https://example.com/", CLEAN.format(token="b"), False),            # only the token differs
    ("https://www.example.com/", CLEAN.format(token="b"), False),        # www is the same site
    ("https://pharma-shop.test/", CLEAN.format(token="b"), True),        # redirected elsewhere
    ("https://example.com/", SPAMMY.format(token="b"), True),            # hidden spam
])
def test_compare(other_url, other_html, suspicious):
    baseline = page_view("Browser", "https://example.com/", 200, CLEAN.format(token="a"))
    other = page_view("Google visitor", other_url, 200, other_html)
    assert compare(baseline, other).suspicious is suspicious


def test_one_or_two_extra_domains_are_noise():
    two_more = CLEAN.replace("</body>", '<a href="https://ad-one.test/">x</a><a href="https://ad-two.test/">y</a></body>')
    baseline = page_view("Browser", "https://example.com/", 200, CLEAN)
    assert not compare(baseline, page_view("Googlebot", "https://example.com/", 200, two_more)).suspicious


def cloaking_site(request: httpx.Request) -> httpx.Response:
    """A hacked site: spam for Googlebot, a redirect for visitors coming from Google search."""
    agent, referer = request.headers.get("User-Agent", ""), request.headers.get("Referer", "")
    if str(request.url) == "https://pharma-shop.test/":
        return httpx.Response(200, html="<p>buy pills</p>")
    if agent == GOOGLEBOT_UA:
        return httpx.Response(200, html=SPAMMY.format(token="x"))
    if agent == MOBILE_UA and "google." in referer:
        return httpx.Response(302, headers={"Location": "https://pharma-shop.test/"})
    return httpx.Response(200, html=CLEAN.format(token="x"))


def test_http_check_finds_both_kinds_of_cloaking():
    result = HttpCheck("example.com", cloaking=True, http=make_client(httpx.MockTransport(cloaking_site))).run()

    assert [view.profile for view in result.views] == ["Browser", "Googlebot", "Google visitor"]
    messages = [finding.message for finding in result.findings if finding.code == "HTTP_CLOAKING"]
    assert len(messages) == 2
    assert "spam words (casino, viagra)" in messages[0]
    assert "redirected to https://pharma-shop.test/" in messages[1]


def test_cloaking_is_off_by_default():
    result = HttpCheck("example.com", http=make_client(httpx.MockTransport(cloaking_site))).run()
    assert result.views == () and result.findings == []


def test_failed_baseline_skips_the_comparison():
    def handler(request):
        if request.headers.get("User-Agent", "").startswith("DomainScope"):
            return httpx.Response(200, html="<p>ok</p>")
        raise httpx.ConnectError("refused")

    result = HttpCheck("example.com", cloaking=True, http=make_client(httpx.MockTransport(handler))).run()
    assert [finding.code for finding in result.findings] == ["HTTP_CLOAKING_SKIPPED"]
