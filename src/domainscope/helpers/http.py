from importlib.metadata import version

import httpx

TIMEOUT_SECONDS = 10.0

# Set once per run by the CLI (config.toml, -A, --timeout); "" = the default DomainScope/<version>.
# Module settings rather than parameters, so the checks building clients don't all need the config.
_user_agent = ""
_timeout = TIMEOUT_SECONDS


def set_user_agent(value: str) -> None:
    global _user_agent
    _user_agent = value


def set_timeout(seconds: float) -> None:
    global _timeout
    _timeout = seconds


def user_agent() -> str:
    return _user_agent or f"DomainScope/{version('domainscope')}"


def make_client(transport: httpx.BaseTransport | None = None) -> httpx.Client:
    """The one configured httpx client every HTTP-based check uses."""
    return httpx.Client(
        timeout=_timeout,
        headers={"User-Agent": user_agent()},
        transport=transport,  # tests pass an httpx.MockTransport; None = the real network
    )
