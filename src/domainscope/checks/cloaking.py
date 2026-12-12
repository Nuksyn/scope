"""Compare what a normal visitor, Googlebot and a Google-search visitor get from the same site.

Hacked sites often show spam only to search engines (to rank it) or redirect only visitors who
come from Google (so the owner, typing the address, never sees it). Raw HTML differs on every load
(tokens, ads), so only stable signals are compared: where the redirects end, which domains the
page links to, and which spam words appear.
"""
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit
import re

from bs4 import BeautifulSoup

BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/131.0.0.0 Safari/537.36")
GOOGLEBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
MOBILE_UA = ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/131.0.0.0 Mobile Safari/537.36")

# Name -> request headers. The browser view is the baseline the others are compared with.
PROFILES = {
    "Browser": {"User-Agent": BROWSER_UA},
    "Googlebot": {"User-Agent": GOOGLEBOT_UA},
    "Google visitor": {"User-Agent": MOBILE_UA, "Referer": "https://www.google.com/"},
}
BASELINE = "Browser"

# Words typical of injected SEO spam. Only words the baseline page doesn't have count.
SPAM_WORDS = ("viagra", "cialis", "casino", "betting", "poker", "payday loan", "replica", "porn",
              "escort", "pharmacy", "slot online", "judi", "togel", "gacor")
SPAM_PATTERN = re.compile(r"\b(" + "|".join(re.escape(word) for word in SPAM_WORDS) + r")\b", re.IGNORECASE)
MIN_EXTRA_DOMAINS = 3  # fewer extra link domains is normal noise (rotating ads, A/B tests)


@dataclass(frozen=True)
class PageView:
    """What one visitor profile got: where the redirects ended and the stable page signals."""
    profile: str
    final_url: str | None = None
    status: int | None = None
    link_domains: frozenset[str] = frozenset()
    spam_words: frozenset[str] = frozenset()
    error: str | None = None


@dataclass(frozen=True)
class Difference:
    """How one profile's view differs from the browser's (empty fields = no difference)."""
    profile: str
    final_url: str | None = None                 # set when the redirects end somewhere else
    extra_domains: tuple[str, ...] = ()
    extra_spam_words: tuple[str, ...] = ()

    @property
    def suspicious(self) -> bool:
        return bool(self.final_url or len(self.extra_domains) >= MIN_EXTRA_DOMAINS or self.extra_spam_words)


def page_view(profile: str, final_url: str, status: int, html: str | None) -> PageView:
    """Extract the stable signals from one profile's final page."""
    if not html:
        return PageView(profile, final_url, status)
    soup = BeautifulSoup(html, "html.parser")
    domains = set()
    for link in soup.find_all("a", href=True):
        host = urlsplit(urljoin(final_url, link["href"])).hostname
        if host:
            domains.add(host.removeprefix("www."))
    words = {match.lower() for match in SPAM_PATTERN.findall(soup.get_text(" "))}
    return PageView(profile, final_url, status, frozenset(domains), frozenset(words))


def compare(baseline: PageView, other: PageView) -> Difference:
    """What `other` got that the baseline (a normal browser) didn't."""
    moved = other.final_url if _site(other.final_url) != _site(baseline.final_url) else None
    return Difference(
        profile=other.profile,
        final_url=moved,
        extra_domains=tuple(sorted(other.link_domains - baseline.link_domains)),
        extra_spam_words=tuple(sorted(other.spam_words - baseline.spam_words)),
    )


def _site(url: str | None) -> str | None:
    """The host without 'www.', so example.com and www.example.com count as the same site."""
    host = urlsplit(url).hostname if url else None
    return host.removeprefix("www.") if host else None
