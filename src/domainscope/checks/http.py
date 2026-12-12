from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address
from time import perf_counter
from urllib.parse import urljoin, urlsplit

import httpx

from domainscope.exceptions import HttpError, HttpTimeoutError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.http import make_client
from domainscope.helpers.log import logged
from domainscope.helpers.target import Target

MAX_REDIRECTS = 10
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


@dataclass(frozen=True)
class Hop:
    """One request in the redirect chain."""
    url: str
    status: int
    reason: str
    ttfb_ms: int                         # time to first byte: request sent -> response headers received
    pinned: bool = False                 # sent to the --ip address (False: resolved with normal DNS)
    location: str | None = None          # the redirect target, as the server wrote it
    headers: tuple[tuple[str, str], ...] = ()  # in order, duplicates kept (e.g. several Set-Cookie)


@dataclass
class HttpResult:
    """Every hop from https://<target>/ to the final response."""
    target: Target
    pinned_ip: str | None = None
    hops: list[Hop] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    error: HttpError | None = None


class HttpCheck:
    """GETs https://<target>/ and follows redirects itself, so every hop is timed and shown."""

    def __init__(self, target: Target | str, ip: IPv4Address | IPv6Address | None = None,
                 http: httpx.Client | None = None):
        self.target = Target.parse(target) if isinstance(target, str) else target
        self._ip = ip  # --ip: requests for the target's own host go here; other hosts use normal DNS
        self._http = http

    def run(self) -> HttpResult:
        result = HttpResult(self.target, pinned_ip=str(self._ip) if self._ip else None)
        client = self._http or make_client()
        url = f"https://{self.target.host}/"
        seen = set()
        try:
            while True:
                if url in seen:
                    result.findings.append(Finding(Severity.CRITICAL, "HTTP_REDIRECT_LOOP",
                                                   f"Redirect loop: {url} was already visited. Browsers show "
                                                   "'too many redirects'."))
                    break
                if len(result.hops) > MAX_REDIRECTS:
                    result.findings.append(Finding(Severity.WARNING, "HTTP_TOO_MANY_REDIRECTS",
                                                   f"Stopped after {MAX_REDIRECTS} redirects."))
                    break
                seen.add(url)
                hop = self._fetch(client, url)
                result.hops.append(hop)
                if hop.status not in REDIRECT_STATUSES or not hop.location:
                    break
                url = urljoin(url, hop.location)  # Location may be relative ("/en/")
        except HttpError as e:
            result.error = e
            result.findings.append(Finding(Severity.WARNING, "HTTP_FAILED", f"Request to {url} failed: {e}"))
            return result

        result.findings += self._final_findings(result.hops[-1])
        if self._ip and not all(hop.pinned for hop in result.hops):
            result.findings.append(Finding(Severity.INFO, "HTTP_LEFT_PINNED_IP",
                                           f"A redirect left {self.target.host}: later hops used normal DNS, "
                                           f"not {self._ip}."))
        return result

    def _fetch(self, client: httpx.Client, url: str) -> Hop:
        parts = urlsplit(url)
        pinned = self._ip is not None and parts.hostname == self.target.host
        request_url, headers, extensions = url, {}, {}
        if pinned:
            ip = f"[{self._ip}]" if self._ip.version == 6 else str(self._ip)
            port = f":{parts.port}" if parts.port else ""
            request_url = parts._replace(netloc=ip + port).geturl()  # connect to the IP...
            headers["Host"] = parts.netloc                            # ...but ask for the domain
            if parts.scheme == "https":
                extensions["sni_hostname"] = parts.hostname           # and present/verify the domain's cert
        request = client.build_request("GET", request_url, headers=headers, extensions=extensions)
        try:
            start = perf_counter()
            response = client.send(request, stream=True)  # stream: returns as soon as the headers arrive
            ttfb_ms = round((perf_counter() - start) * 1000)
            response.close()                              # the body isn't needed (yet)
        except httpx.TimeoutException as e:
            raise logged(HttpTimeoutError(f"{url} timed out"), e) from e
        except httpx.HTTPError as e:
            raise logged(HttpError(_describe(e)), e) from e
        return Hop(url=url, status=response.status_code, reason=response.reason_phrase, ttfb_ms=ttfb_ms,
                   pinned=pinned, location=response.headers.get("location"),
                   headers=tuple(response.headers.multi_items()))

    @staticmethod
    def _final_findings(hop: Hop) -> list[Finding]:
        if hop.status >= 500:
            return [Finding(Severity.CRITICAL, "HTTP_SERVER_ERROR",
                            f"The final response is {hop.status} {hop.reason}: the server or the site's code failed.")]
        if hop.status >= 400:
            return [Finding(Severity.WARNING, "HTTP_CLIENT_ERROR", f"The final response is {hop.status} {hop.reason}.")]
        return []


def _describe(error: httpx.HTTPError) -> str:
    """A readable reason; certificate problems point to the ssl command."""
    text = str(error) or type(error).__name__
    if "CERTIFICATE_VERIFY_FAILED" in text:
        return "the TLS certificate isn't trusted (run: scope ssl <domain> for details)"
    return text
