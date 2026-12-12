from importlib.metadata import version

import httpx

TIMEOUT_SECONDS = 10.0


def make_client(transport: httpx.BaseTransport | None = None) -> httpx.Client:
    """The one configured httpx client every HTTP-based check uses."""
    return httpx.Client(
        timeout=TIMEOUT_SECONDS,
        headers={"User-Agent": f"DomainScope/{version('domainscope')}"},
        transport=transport,  # tests pass an httpx.MockTransport; None = the real network
    )
