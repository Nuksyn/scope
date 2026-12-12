from importlib.metadata import version
from ipaddress import ip_address

import httpx
import pytest

from domainscope.checks.http import HttpCheck, MAX_REDIRECTS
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
