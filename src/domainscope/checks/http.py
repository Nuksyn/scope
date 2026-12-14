from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address
from time import perf_counter
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup
import httpx

from domainscope.checks.cloaking import (
    PROFILES, BASELINE, MIN_EXTRA_DOMAINS, PageView, Difference, page_view, compare,
)
from domainscope.exceptions import HttpError, HttpTimeoutError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.http import make_client, user_agent
from domainscope.helpers.log import logged
from domainscope.helpers.target import Target, DomainTarget

MAX_REDIRECTS = 10
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
MAX_BODY_BYTES = 5_000_000   # enough for any real HTML page; stops a huge download
MAX_IMAGES = 50              # images checked per page
IMAGE_THREADS = 8
# Tags whose URL attribute loads a resource into the page (an http:// one there = mixed content).
RESOURCE_ATTRIBUTES = {"img": "src", "script": "src", "link": "href", "iframe": "src",
                       "source": "src", "video": "src", "audio": "src", "embed": "src", "object": "data"}
LOADED_LINK_RELS = {"stylesheet", "icon", "preload", "modulepreload"}  # <link> types that load their href
# Headers in which a server cache or CDN says whether it served the response (HIT) or not (MISS, BYPASS...).
CACHE_STATUS_HEADERS = ("x-proxy-cache", "x-cache", "x-cache-status", "cf-cache-status", "cache-status",
                        "x-litespeed-cache", "x-fastcgi-cache", "x-varnish-cache", "x-drupal-cache")
# Shown next to them: whether caching is on, and for how long / where a response may be cached.
CACHE_POLICY_HEADERS = ("x-cache-enabled", "cache-control", "age", "expires")
CACHE_TEST_REQUESTS = 10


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


@dataclass(frozen=True)
class Entry:
    """--redirects: one way into the site (e.g. http://www.example.com/) and where it ends up."""
    start: str
    hops: tuple[Hop, ...] = ()
    error: str | None = None  # the request failed (e.g. no DNS for www), or a redirect loop

    @property
    def final(self) -> Hop | None:
        return self.hops[-1] if self.hops and not self.error else None


@dataclass
class HttpResult:
    """Every hop from https://<target>/ to the final response, plus checks on the final HTML page."""
    target: Target
    pinned_ip: str | None = None
    hops: list[Hop] = field(default_factory=list)
    mixed_content: tuple[str, ...] = ()  # http:// resources on an https:// page
    images: tuple[Image, ...] = ()
    views: tuple[PageView, ...] = ()     # --cloaking: what each visitor profile got
    differences: tuple[Difference, ...] = ()  # --cloaking: how each differs from a normal browser
    entries: tuple[Entry, ...] = ()      # --redirects: http/https x bare/www, each followed to its end
    cache_test: tuple[Hop | None, ...] = ()  # --cache-test: each repeat request (None: it failed)
    findings: list[Finding] = field(default_factory=list)
    error: HttpError | None = None


class HttpCheck:
    """GETs https://<target>/ and follows redirects itself, so every hop is timed and shown."""

    def __init__(self, target: Target | str, ip: IPv4Address | IPv6Address | None = None,
                 cloaking: bool = False, cache_test: bool = False, redirects: bool = False,
                 page_checks: bool = True, http: httpx.Client | None = None):
        self.target = Target.parse(target) if isinstance(target, str) else target
        self._ip = ip  # --ip: requests for the target's own host go here; other hosts use normal DNS
        self._cloaking = cloaking  # also fetch as Googlebot / Google visitor and compare
        self._cache_test = cache_test  # also request the final URL CACHE_TEST_REQUESTS times, counting HITs
        self._redirects = redirects  # also follow http://, http://www. and https://www. to their ends
        self._page_checks = page_checks  # mixed content + images (off for --headers: no image requests)
        self._http = http

    def run(self) -> HttpResult:
        result = HttpResult(self.target, pinned_ip=str(self._ip) if self._ip else None)
        client = self._http or make_client()
        try:
            body = self._follow(client, result.hops, result.findings)
        except HttpError as e:
            result.error = e
            result.findings.append(Finding(Severity.WARNING, "HTTP_FAILED", f"Request failed: {e}"))
            return result

        result.findings += self._final_findings(result.hops[-1])
        if body and self._page_checks:
            self._check_page(client, result, body)
        if self._ip and not all(hop.pinned for hop in result.hops):
            result.findings.append(Finding(Severity.INFO, "HTTP_LEFT_PINNED_IP",
                                           f"A redirect left {self.target.host}: later hops used normal DNS, "
                                           f"not {self._ip}."))
        if self._cloaking:
            self._check_cloaking(client, result)
        if self._cache_test:
            self._check_cache(client, result)
        if self._redirects:
            self._check_redirects(client, result)
        return result

    def _entry_points(self) -> list[str]:
        """http and https, for the host and (for a domain) its www / bare twin: how visitors type it."""
        host = self.target.host
        hosts = [host]
        if isinstance(self.target, DomainTarget):
            hosts.append(host.removeprefix("www.") if host.startswith("www.") else f"www.{host}")
        hosts = [f"[{h}]" if ":" in h else h for h in hosts]  # IPv6 needs brackets in a URL
        return [f"{scheme}://{h}/" for h in hosts for scheme in ("http", "https")]

    def _check_redirects(self, client: httpx.Client, result: HttpResult) -> None:
        """Follow every entry point (in parallel) and flag http that stays http, or entries ending apart."""
        with ThreadPoolExecutor(max_workers=4) as pool:
            result.entries = tuple(pool.map(lambda url: self._follow_entry(client, url), self._entry_points()))

        http_entry = result.entries[0]  # http://<host>/
        if http_entry.final and http_entry.final.url.startswith("http://") and http_entry.final.status < 400:
            result.findings.append(Finding(Severity.WARNING, "HTTP_NO_HTTPS_REDIRECT",
                                           f"{http_entry.start} doesn't redirect to https://: visitors who type "
                                           "the address get an unencrypted page."))
        # Compared without the scheme: http that stays http is the warning above; this is about www vs bare.
        endings = {entry.final.url.split("://", 1)[1] for entry in result.entries
                   if entry.final and entry.final.status < 400}
        if len(endings) > 1:
            result.findings.append(Finding(Severity.INFO, "HTTP_REDIRECTS_DIFFER",
                                           f"The www and bare addresses end on different sites: "
                                           f"{', '.join(sorted(endings))}. Usually one redirects to the other."))

    def _follow_entry(self, client: httpx.Client, url: str) -> Entry:
        hops, loop = [], []
        try:
            self._follow(client, hops, loop, start=url)
        except HttpError as e:
            return Entry(url, tuple(hops), error=str(e))
        return Entry(url, tuple(hops), error="redirect loop" if loop else None)

    def _check_cache(self, client: httpx.Client, result: HttpResult) -> None:
        """Request the final URL again and again: a cached page should come back as HIT after the first try."""
        # marked in the User-Agent, so these requests are easy to find (or exclude) in the site's access log
        headers = {"User-Agent": f"{user_agent()} (cache-test)"}
        probes = []
        for _ in range(CACHE_TEST_REQUESTS):
            try:
                hop, _body = self._fetch(client, result.hops[-1].url, headers=headers)
            except HttpError:
                hop = None  # already logged; one failed request doesn't stop the test
            probes.append(hop)
        result.cache_test = tuple(probes)
        verdicts = [cache_hit(hop) if hop else None for hop in probes]
        hits = verdicts.count(True)
        if hits == 0:
            reason = "none said HIT" if False in verdicts else "no cache header was sent"
            result.findings.append(Finding(Severity.INFO, "HTTP_NOT_CACHED",
                                           f"0 of {CACHE_TEST_REQUESTS} requests came from a cache ({reason}): "
                                           "every visit is built by the site's code, which is slower."))

    def _follow(self, client: httpx.Client, hops: list[Hop], findings: list[Finding],
                headers: dict | None = None, start: str | None = None) -> str | None:
        """Request `start` (default https://<target>/) and follow redirects, appending every hop to `hops`
        (so the ones before a failure are kept). Returns the final page's HTML, if any."""
        host = f"[{self.target.host}]" if ":" in self.target.host else self.target.host  # IPv6 needs brackets in a URL
        url = start or f"https://{host}/"
        seen = set()
        body = None
        while True:
            if url in seen:
                findings.append(Finding(Severity.CRITICAL, "HTTP_REDIRECT_LOOP",
                                        f"Redirect loop: {url} was already visited. Browsers show "
                                        "'too many redirects'."))
                return body
            if len(hops) > MAX_REDIRECTS:
                findings.append(Finding(Severity.WARNING, "HTTP_TOO_MANY_REDIRECTS",
                                        f"Stopped after {MAX_REDIRECTS} redirects."))
                return body
            seen.add(url)
            hop, body = self._fetch(client, url, read_html=True, headers=headers)
            hops.append(hop)
            if hop.status not in REDIRECT_STATUSES or not hop.location:
                return body
            url = urljoin(url, hop.location)  # Location may be relative ("/en/")

    def _check_cloaking(self, client: httpx.Client, result: HttpResult) -> None:
        """Fetch the site as each visitor profile and compare with what a normal browser gets."""
        views = {}
        for profile, headers in PROFILES.items():
            hops = []
            try:
                body = self._follow(client, hops, [], headers=headers)
            except HttpError as e:
                views[profile] = PageView(profile, error=str(e))
                continue
            views[profile] = page_view(profile, hops[-1].url, hops[-1].status, body)
        result.views = tuple(views.values())

        baseline = views[BASELINE]
        if baseline.error:
            result.findings.append(Finding(Severity.INFO, "HTTP_CLOAKING_SKIPPED",
                                           f"Cloaking check skipped: the browser view failed ({baseline.error})."))
            return
        result.differences = tuple(compare(baseline, view) for name, view in views.items()
                                   if name != BASELINE and not view.error)
        for difference in result.differences:
            if difference.suspicious:
                result.findings.append(Finding(Severity.CRITICAL, "HTTP_CLOAKING", _cloaking_message(difference)))

    def _fetch(self, client: httpx.Client, url: str, read_html: bool = False,
               headers: dict | None = None) -> tuple[Hop, str | None]:
        """One GET, timed to the response headers. With read_html, a 2xx HTML body is read too."""
        parts = urlsplit(url)
        pinned = self._ip is not None and parts.hostname == self.target.host
        request_url, headers, extensions = url, dict(headers or {}), {}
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
            raise logged(HttpError(f"{url}: {_describe(e)}"), e) from e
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


def cache_verdict(value: str) -> bool | None:
    """True for a cache HIT, False for a MISS (or BYPASS, EXPIRED, DYNAMIC...), None when the value doesn't say."""
    text = value.lower()
    if "hit" in text:  # "HIT", "TCP_HIT", "Hit from cloudfront", "ExampleCache; hit"
        return True
    if any(word in text for word in ("miss", "bypass", "expired", "dynamic", "stale", "uncacheable")):
        return False
    return None


def cache_hit(hop: Hop) -> bool | None:
    """The response's cache verdict: the first cache-status header that says HIT or MISS."""
    for name, value in hop.headers:
        if name.lower() in CACHE_STATUS_HEADERS and cache_verdict(value) is not None:
            return cache_verdict(value)
    return None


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


def _cloaking_message(difference: Difference) -> str:
    """Plain-language summary of a suspicious difference; the site may be hacked."""
    parts = []
    if difference.final_url:
        parts.append(f"is redirected to {difference.final_url}")
    if difference.extra_spam_words:
        parts.append(f"sees spam words ({', '.join(difference.extra_spam_words)})")
    if len(difference.extra_domains) >= MIN_EXTRA_DOMAINS:
        parts.append(f"sees links to {len(difference.extra_domains)} extra domains")
    return (f"{difference.profile} {' and '.join(parts)}, unlike a normal browser. "
            "Typical of a hacked site hiding SEO spam from its owner.")


def _describe(error: httpx.HTTPError) -> str:
    """A readable reason; certificate problems point to the ssl command."""
    text = str(error) or type(error).__name__
    if "CERTIFICATE_VERIFY_FAILED" in text:
        return "the TLS certificate isn't trusted (run: scope ssl <domain> for details)"
    return text
