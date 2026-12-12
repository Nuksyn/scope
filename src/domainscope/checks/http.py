from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address
from time import perf_counter
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup
import httpx

from domainscope.exceptions import HttpError, HttpTimeoutError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.http import make_client
from domainscope.helpers.log import logged
from domainscope.helpers.target import Target

MAX_REDIRECTS = 10
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
MAX_BODY_BYTES = 5_000_000   # enough for any real HTML page; stops a huge download
MAX_IMAGES = 50              # images checked per page
IMAGE_THREADS = 8
# Tags whose URL attribute loads a resource into the page (an http:// one there = mixed content).
RESOURCE_ATTRIBUTES = {"img": "src", "script": "src", "link": "href", "iframe": "src",
                       "source": "src", "video": "src", "audio": "src", "embed": "src", "object": "data"}
LOADED_LINK_RELS = {"stylesheet", "icon", "preload", "modulepreload"}  # <link> types that load their href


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


@dataclass(frozen=True)
class Image:
    """One <img> on the final page and whether it actually loads as an image."""
    url: str
    ok: bool
    problem: str | None = None           # e.g. "404 Not Found", "text/html, not an image"


@dataclass
class HttpResult:
    """Every hop from https://<target>/ to the final response, plus checks on the final HTML page."""
    target: Target
    pinned_ip: str | None = None
    hops: list[Hop] = field(default_factory=list)
    mixed_content: tuple[str, ...] = ()  # http:// resources on an https:// page
    images: tuple[Image, ...] = ()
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
                hop, body = self._fetch(client, url, read_html=True)
                result.hops.append(hop)
                if hop.status not in REDIRECT_STATUSES or not hop.location:
                    break
                url = urljoin(url, hop.location)  # Location may be relative ("/en/")
        except HttpError as e:
            result.error = e
            result.findings.append(Finding(Severity.WARNING, "HTTP_FAILED", f"Request to {url} failed: {e}"))
            return result

        result.findings += self._final_findings(result.hops[-1])
        if body:
            self._check_page(client, result, body)
        if self._ip and not all(hop.pinned for hop in result.hops):
            result.findings.append(Finding(Severity.INFO, "HTTP_LEFT_PINNED_IP",
                                           f"A redirect left {self.target.host}: later hops used normal DNS, "
                                           f"not {self._ip}."))
        return result

    def _fetch(self, client: httpx.Client, url: str, read_html: bool = False) -> tuple[Hop, str | None]:
        """One GET, timed to the response headers. With read_html, a 2xx HTML body is read too."""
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
            body = _read_html(response) if read_html else None
            response.close()
        except httpx.TimeoutException as e:
            raise logged(HttpTimeoutError(f"{url} timed out"), e) from e
        except httpx.HTTPError as e:
            raise logged(HttpError(_describe(e)), e) from e
        hop = Hop(url=url, status=response.status_code, reason=response.reason_phrase, ttfb_ms=ttfb_ms,
                  pinned=pinned, location=response.headers.get("location"),
                  headers=tuple(response.headers.multi_items()))
        return hop, body

    def _check_page(self, client: httpx.Client, result: HttpResult, html: str) -> None:
        """Mixed content and broken images on the final page."""
        page_url = result.hops[-1].url
        soup = BeautifulSoup(html, "html.parser")  # stdlib parser: no extra dependency

        if page_url.startswith("https://"):
            result.mixed_content = _insecure_resources(soup)
        if result.mixed_content:
            result.findings.append(Finding(Severity.WARNING, "HTTP_MIXED_CONTENT",
                                           f"{len(result.mixed_content)} resource(s) load over plain http:// on an "
                                           "https:// page: browsers block them or drop the padlock."))

        image_urls = _image_urls(soup, page_url)
        with ThreadPoolExecutor(IMAGE_THREADS) as pool:  # images are independent: check them in parallel
            result.images = tuple(pool.map(lambda url: self._check_image(client, url), image_urls))
        broken = [image for image in result.images if not image.ok]
        if broken:
            result.findings.append(Finding(Severity.WARNING, "HTTP_BROKEN_IMAGES",
                                           f"{len(broken)} of {len(result.images)} image(s) don't load."))

    def _check_image(self, client: httpx.Client, url: str) -> Image:
        try:
            hop, _ = self._fetch(client, url)
        except HttpError as e:
            return Image(url, ok=False, problem=str(e))
        if hop.status != 200:
            return Image(url, ok=False, problem=f"{hop.status} {hop.reason}")
        content_type = dict(hop.headers).get("content-type", "")
        if not content_type.startswith("image/"):
            return Image(url, ok=False, problem=f"{content_type or 'no content type'}, not an image")
        return Image(url, ok=True)

    @staticmethod
    def _final_findings(hop: Hop) -> list[Finding]:
        if hop.status >= 500:
            return [Finding(Severity.CRITICAL, "HTTP_SERVER_ERROR",
                            f"The final response is {hop.status} {hop.reason}: the server or the site's code failed.")]
        if hop.status >= 400:
            return [Finding(Severity.WARNING, "HTTP_CLIENT_ERROR", f"The final response is {hop.status} {hop.reason}.")]
        return []


def _read_html(response: httpx.Response) -> str | None:
    """The body of a successful HTML response, at most MAX_BODY_BYTES; None for anything else."""
    if not response.is_success or "text/html" not in response.headers.get("content-type", ""):
        return None
    body = b""
    for chunk in response.iter_bytes():
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            break
    return body.decode(response.encoding or "utf-8", errors="replace")


def _insecure_resources(soup: BeautifulSoup) -> tuple[str, ...]:
    """Every http:// URL the page loads as a resource (each once, grouped by tag type)."""
    found = []
    for tag, attribute in RESOURCE_ATTRIBUTES.items():
        for element in soup.find_all(tag):
            if tag == "link" and not set(element.get("rel", [])) & LOADED_LINK_RELS:
                continue  # e.g. rel="canonical" is just a reference, nothing is loaded
            url = element.get(attribute, "")
            if url.startswith("http://") and url not in found:
                found.append(url)
    return tuple(found)


def _image_urls(soup: BeautifulSoup, page_url: str) -> list[str]:
    """Absolute URLs of the page's images (each once), at most MAX_IMAGES."""
    urls = []
    for img in soup.find_all("img"):
        src = _image_source(img)
        if src:
            url = urljoin(page_url, src)  # src may be relative ("/logo.png")
            if url not in urls:
                urls.append(url)
    return urls[:MAX_IMAGES]


def _image_source(img) -> str | None:
    """src, or data-src when src is missing or a placeholder (lazy loading); data: URIs aren't fetched."""
    src = img.get("src", "")
    if not src or src.startswith("data:"):
        src = img.get("data-src", "")
    return src if src and not src.startswith("data:") else None


def _describe(error: httpx.HTTPError) -> str:
    """A readable reason; certificate problems point to the ssl command."""
    text = str(error) or type(error).__name__
    if "CERTIFICATE_VERIFY_FAILED" in text:
        return "the TLS certificate isn't trusted (run: scope ssl <domain> for details)"
    return text
