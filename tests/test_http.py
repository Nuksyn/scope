from importlib.metadata import version

import httpx

from domainscope.helpers.http import make_client


def test_client_sends_tool_user_agent():
    seen = {}

    def handler(request):
        seen["ua"] = request.headers["User-Agent"]
        return httpx.Response(200)

    make_client(httpx.MockTransport(handler)).get("https://example.com/")
    assert seen["ua"] == f"DomainScope/{version('domainscope')}"
