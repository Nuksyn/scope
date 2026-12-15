from importlib.metadata import version
from ipaddress import ip_address

import httpx
import pytest

from domainscope.checks.http import HttpCheck, MAX_REDIRECTS, CACHE_TEST_REQUESTS, cache_verdict, cache_hit
from domainscope.helpers.findings import Severity
from domainscope.exceptions import HttpError, HttpTimeoutError
from domainscope.helpers.http import make_client


def test_client_sends_tool_user_agent():
    seen = {}

    def handler(request):
        seen["ua"] = request.headers["User-Agent"]
        return httpx.Response(200)

    make_client(httpx.MockTransport(handler)).get("https://example.com/")
    assert seen["ua"] == f"DomainScope/{version('domainscope')}"


# HttpCheck (checks/http.py): a fake web served by httpx.MockTransport.

def fake_web(routes: dict, seen: list | None = None) -> httpx.Client:
    """routes: url -> (status, headers) or an exception to raise; seen collects every request."""
    def handler(request):
        if seen is not None:
            seen.append(request)
        answer = routes[str(request.url)]
        if isinstance(answer, Exception):
            raise answer
        status, headers = answer
        return httpx.Response(status, headers=headers)
    return make_client(httpx.MockTransport(handler))


def codes(result) -> list[str]:
    return [finding.code for finding in result.findings]


def test_follows_redirects_hop_by_hop():
    web = fake_web({
        "https://example.com/": (301, {"Location": "https://www.example.com/"}),
        "https://www.example.com/": (302, {"Location": "/en/"}),  # relative
        "https://www.example.com/en/": (200, {"Server": "nginx"}),
    })
    result = HttpCheck("example.com", http=web).run()

    assert [(hop.status, hop.url) for hop in result.hops] == [
        (301, "https://example.com/"), (302, "https://www.example.com/"), (200, "https://www.example.com/en/")]
    assert ("server", "nginx") in result.hops[-1].headers
    assert result.findings == []


def test_redirect_loop():
    web = fake_web({
        "https://example.com/": (301, {"Location": "https://www.example.com/"}),
        "https://www.example.com/": (301, {"Location": "https://example.com/"}),
    })
    result = HttpCheck("example.com", http=web).run()
    assert len(result.hops) == 2
    assert codes(result) == ["HTTP_REDIRECT_LOOP"]


def test_too_many_redirects():
    routes = {f"https://example.com/{i}" if i else "https://example.com/": (302, {"Location": f"/{i + 1}"})
              for i in range(20)}
    result = HttpCheck("example.com", http=fake_web(routes)).run()
    assert len(result.hops) == MAX_REDIRECTS + 1
    assert codes(result) == ["HTTP_TOO_MANY_REDIRECTS"]


@pytest.mark.parametrize("status, expected", [(503, ["HTTP_SERVER_ERROR"]), (404, ["HTTP_CLIENT_ERROR"]), (204, [])])
def test_final_status_findings(status, expected):
    result = HttpCheck("example.com", http=fake_web({"https://example.com/": (status, {})})).run()
    assert codes(result) == expected


@pytest.mark.parametrize("error, expected", [
    (httpx.ReadTimeout("slow"), HttpTimeoutError),
    (httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"), HttpError),
])
def test_request_errors(error, expected):
    result = HttpCheck("example.com", http=fake_web({"https://example.com/": error})).run()
    assert type(result.error) is expected
    assert codes(result) == ["HTTP_FAILED"]


def test_untrusted_certificate_points_to_ssl_command():
    error = httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
    result = HttpCheck("example.com", http=fake_web({"https://example.com/": error})).run()
    assert "scope ssl" in str(result.error)


@pytest.mark.parametrize("ip, request_url", [
    ("192.0.2.1", "https://192.0.2.1/"),
    ("2001:db8::1", "https://[2001:db8::1]/"),
])
def test_pinned_ip_keeps_domain_in_host_and_sni(ip, request_url):
    seen = []
    web = fake_web({
        request_url: (301, {"Location": "https://www.example.com/"}),
        "https://www.example.com/": (200, {}),  # another host: normal DNS, not the pinned IP
    }, seen)
    result = HttpCheck("example.com", ip=ip_address(ip), http=web).run()

    assert seen[0].headers["Host"] == "example.com"
    assert seen[0].extensions["sni_hostname"] == "example.com"
    assert "sni_hostname" not in seen[1].extensions
    assert [hop.pinned for hop in result.hops] == [True, False]
    assert result.hops[0].url == "https://example.com/"  # shown with the domain, not the IP
    assert codes(result) == ["HTTP_LEFT_PINNED_IP"]


# Page checks: mixed content and broken images on the final HTML page.

PAGE = """<html><head>
<link rel="stylesheet" href="http://cdn.test/style.css">
<link rel="canonical" href="http://example.com/">
<script src="http://cdn.test/app.js"></script>
</head><body>
<img src="/ok.png"><img src="/ok.png">
<img src="data:image/gif;base64,R0lGOD" data-src="/lazy.jpg">
<img src="https://example.com/missing.png">
<img src="/html.png">
<img src="data:image/gif;base64,R0lGOD">
<a href="http://elsewhere.test/">a plain link is not a resource</a>
</body></html>"""


def page_web(page: str = PAGE, url: str = "https://example.com/") -> httpx.Client:
    def handler(request):
        routes = {
            url: httpx.Response(200, html=page),
            "https://example.com/ok.png": httpx.Response(200, headers={"Content-Type": "image/png"}),
            "https://example.com/lazy.jpg": httpx.Response(200, headers={"Content-Type": "image/jpeg"}),
            "https://example.com/missing.png": httpx.Response(404),
            "https://example.com/html.png": httpx.Response(200, html="<p>soft 404</p>"),
        }
        return routes[str(request.url)]
    return make_client(httpx.MockTransport(handler))


def test_mixed_content_only_counts_loaded_resources():
    result = HttpCheck("example.com", http=page_web()).run()
    assert result.mixed_content == ("http://cdn.test/app.js", "http://cdn.test/style.css")  # grouped by tag
    assert "HTTP_MIXED_CONTENT" in codes(result)


def test_images_checked_once_with_lazy_src_and_content_type():
    result = HttpCheck("example.com", http=page_web()).run()
    images = {image.url: image for image in result.images}

    assert list(images) == ["https://example.com/ok.png", "https://example.com/lazy.jpg",
                            "https://example.com/missing.png", "https://example.com/html.png"]
    assert images["https://example.com/lazy.jpg"].ok
    assert images["https://example.com/missing.png"].problem == "404 Not Found"
    assert images["https://example.com/html.png"].problem.endswith("not an image")
    assert "HTTP_BROKEN_IMAGES" in codes(result)


def test_clean_page_has_no_page_findings():
    result = HttpCheck("example.com", http=page_web('<img src="/ok.png">')).run()
    assert result.findings == [] and result.images[0].ok


def test_non_html_response_is_not_parsed():
    web = fake_web({"https://example.com/": (200, {"Content-Type": "application/json"})})
    result = HttpCheck("example.com", http=web).run()
    assert (result.images, result.mixed_content) == ((), ())


def test_ipv6_target_gets_brackets_in_the_url():
    result = HttpCheck("2001:db8::1", http=fake_web({"https://[2001:db8::1]/": (200, {})})).run()
    assert [hop.url for hop in result.hops] == ["https://[2001:db8::1]/"]


# Cache: verdicts and --cache-test

@pytest.mark.parametrize("value, expected", [
    ("HIT", True), ("TCP_HIT from proxy", True), ("Hit from cloudfront", True), ("ExampleCache; hit", True),
    ("MISS", False), ("BYPASS", False), ("EXPIRED", False), ("DYNAMIC", False), ("UNKNOWN", None),
])
def test_cache_verdict(value, expected):
    assert cache_verdict(value) is expected


def test_cache_test_counts_hits_after_a_warm_up():
    answers = iter([{}, {"X-Proxy-Cache": "MISS"}] + [{"X-Proxy-Cache": "HIT"}] * 9)  # first run(), then 10 tests
    agents = []
    def handler(request):
        agents.append(request.headers["User-Agent"])
        return httpx.Response(200, headers=next(answers))
    result = HttpCheck("example.com", cache_test=True, http=make_client(httpx.MockTransport(handler))).run()
    assert [cache_hit(hop) for hop in result.cache_test] == [False] + [True] * 9
    assert "(cache-test)" not in agents[0] and all(agent.endswith(" (cache-test)") for agent in agents[1:])
    assert "HTTP_NOT_CACHED" not in codes(result)


def test_cache_test_without_cache_headers_is_an_info_finding():
    result = HttpCheck("example.com", cache_test=True, http=fake_web({"https://example.com/": (200, {})})).run()
    assert [cache_hit(hop) for hop in result.cache_test] == [None] * CACHE_TEST_REQUESTS
    finding = next(f for f in result.findings if f.code == "HTTP_NOT_CACHED")
    assert finding.severity is Severity.INFO and "no cache header" in finding.message


# --redirects: the four entry points

def test_redirects_follows_every_entry_point():
    web = fake_web({
        "https://example.com/": (200, {}),
        "http://example.com/": (301, {"Location": "https://example.com/"}),
        "http://www.example.com/": (301, {"Location": "https://example.com/"}),
        "https://www.example.com/": (301, {"Location": "https://example.com/"}),
    })
    result = HttpCheck("example.com", redirects=True, http=web).run()
    assert [entry.start for entry in result.entries] == [
        "http://example.com/", "https://example.com/", "http://www.example.com/", "https://www.example.com/"]
    assert {entry.final.url for entry in result.entries} == {"https://example.com/"}
    assert result.findings == []  # everything ends on one https page


def test_redirects_flags_http_that_stays_http_and_www_apart():
    web = fake_web({
        "https://example.com/": (200, {}),
        "http://example.com/": (200, {}),                # no redirect to https
        "http://www.example.com/": (301, {"Location": "https://www.example.com/"}),
        "https://www.example.com/": (200, {}),           # www is its own site
    })
    assert codes(HttpCheck("example.com", redirects=True, http=web).run()) == [
        "HTTP_NO_HTTPS_REDIRECT", "HTTP_REDIRECTS_DIFFER"]


def test_redirects_keeps_going_when_one_entry_fails():
    web = fake_web({
        "https://www.example.com/": (200, {}),
        "http://www.example.com/": (301, {"Location": "https://www.example.com/"}),
        "http://example.com/": httpx.ConnectError("no route"),
        "https://example.com/": (301, {"Location": "https://www.example.com/"}),
    })
    result = HttpCheck("www.example.com", redirects=True, http=web).run()
    failed = [entry for entry in result.entries if entry.error]
    assert [entry.start for entry in failed] == ["http://example.com/"]  # the bare twin of www
    assert failed[0].final is None


def test_redirects_on_an_ip_has_no_www():
    web = fake_web({"https://192.0.2.1/": (200, {}), "http://192.0.2.1/": (200, {})})
    result = HttpCheck("192.0.2.1", redirects=True, http=web).run()
    assert [entry.start for entry in result.entries] == ["http://192.0.2.1/", "https://192.0.2.1/"]
