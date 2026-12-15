from domainscope.checks.cloaking import Difference
from domainscope.checks.http import (
    HttpResult, Hop, Entry, CACHE_STATUS_HEADERS, CACHE_POLICY_HEADERS, cache_verdict, cache_hit,
)
from domainscope.helpers.printer import Printer, Status
from domainscope.render.findings import render_findings

CACHE_HEADERS = CACHE_STATUS_HEADERS + CACHE_POLICY_HEADERS
VERDICT_TEXT = {True: "HIT", False: "MISS", None: "no cache status"}


def render_http(result: HttpResult, printer: Printer,
                verbosity: int = 0, show_findings: bool = True) -> None:
    """Print an HttpResult: findings, the redirect chain, then the final response's headers (-v: every hop's)."""
    render_findings(printer, result.findings, show_findings)
    if not result.hops:
        return  # the first request already failed: the finding says why

    with printer.section("Redirect Chain"):
        for position, hop in enumerate(result.hops):
            not_pinned = "  [not pinned]" if result.pinned_ip and not hop.pinned else ""
            printer.line(f"#{position}", f"{hop.status} {hop.reason}  {hop.url}  ({hop.ttfb_ms} ms){not_pinned}",
                         status=_status(hop))
        if result.pinned_ip:
            printer.line("Pinned IP", result.pinned_ip)

    if not result.cache_test:  # the cache test shows the cache headers instead
        first = 0 if verbosity >= 1 else len(result.hops) - 1
        _render_headers(result.hops, printer, first)

    if result.entries:
        _render_entries(result, printer, verbosity)
    _render_cache(result, printer)
    if result.cache_test:
        _render_cache_test(result, printer)

    images = [image for image in result.images if verbosity >= 1 or not image.ok]
    if result.mixed_content or images:
        with printer.section("Page Content"):
            for url in result.mixed_content:
                printer.line("Mixed content", url, status=Status.WARN)
            for image in images:
                printer.line("Image", image.url if image.ok else f"{image.url}  ({image.problem})",
                             status=Status.from_bool(image.ok))


    if result.views:
        _render_cloaking(result, printer, verbosity)


def render_http_headers(result: HttpResult, printer: Printer,
                        verbosity: int = 0, show_findings: bool = True) -> None:
    """--headers, like curl -sIL: every response's status line and all its headers, nothing else."""
    render_findings(printer, result.findings, show_findings)
    _render_headers(result.hops, printer)


def render_http_status(result: HttpResult, printer: Printer,
                       verbosity: int = 0, show_findings: bool = True) -> None:
    """--status-code: one line per response, its status and URL, nothing else."""
    render_findings(printer, result.findings, show_findings)
    if result.hops:
        with printer.section("Status Codes"):
            for position, hop in enumerate(result.hops):
                printer.line(f"#{position}", f"{hop.status} {hop.reason}  {hop.url}", status=_status(hop))


def _render_headers(hops: list[Hop], printer: Printer, first: int = 0) -> None:
    """One section per response from hops[first:]: its status line, then every header."""
    for position, hop in enumerate(hops[first:], start=first):
        with printer.section("Response Headers"):
            printer.line(f"#{position}", f"{hop.status} {hop.reason}  {hop.url}", status=_status(hop))
            for name, value in hop.headers:
                printer.line(name, value)


def _render_cloaking(result: HttpResult, printer: Printer, verbosity: int) -> None:
    """One row per visitor profile: where it ended and what it saw that a browser didn't."""
    differences = {difference.profile: difference for difference in result.differences}
    with printer.section("Search Engine View"):
        for view in result.views:
            if view.error:
                printer.line(view.profile, f"failed: {view.error}", status=Status.WARN)
                continue
            difference = differences.get(view.profile)
            text = f"{view.status}  {view.final_url}"
            if difference and difference.extra_spam_words:
                text += f"  spam words: {', '.join(difference.extra_spam_words)}"
            if difference and difference.extra_domains and (verbosity >= 1 or difference.suspicious):
                text += f"  extra link domains: {', '.join(difference.extra_domains)}"
            printer.line(view.profile, text, status=_cloaking_status(difference))
        # the blind spot, always shown so a clean result isn't over-trusted
        printer.line("Note", "Malware that checks Google's real IP ranges can't be caught from here: "
                             "no finding doesn't prove the site is clean.")


def _render_entries(result: HttpResult, printer: Printer, verbosity: int) -> None:
    """--redirects: one row per entry point, ending where it lands (-v: every hop on the way)."""
    with printer.section("Redirects"):
        for entry in result.entries:
            if entry.error:
                printer.line(entry.start, f"failed: {entry.error}", status=Status.FAIL)
                continue
            if verbosity >= 1:
                path = "  ->  ".join(f"{hop.status} {hop.url}" for hop in entry.hops)
            else:
                redirects = len(entry.hops) - 1
                path = f"{entry.final.status} {entry.final.url}  ({redirects} redirect{'' if redirects == 1 else 's'})"
            printer.line(entry.start, path, status=_entry_status(entry))


def _entry_status(entry: Entry) -> Status:
    """[+] ends on a working https page, [!] ends on http:// or a 4xx, [x] ends on a 5xx."""
    if entry.final.status >= 500:
        return Status.FAIL
    if entry.final.status >= 400 or entry.final.url.startswith("http://"):
        return Status.WARN
    return Status.OK


def _render_cache(result: HttpResult, printer: Printer) -> None:
    """The final response's cache headers ([+] HIT, [!] MISS)."""
    with printer.section("Cache"):
        headers = _cache_headers(result.hops[-1])
        for name, value in headers:
            printer.line(name, value, status=_cache_status(_header_verdict(name, value)))
        if not headers:
            printer.line("Cache headers", "none sent", status=Status.ABSENT)


def _render_cache_test(result: HttpResult, printer: Printer) -> None:
    """--cache-test: each repeat request (verdict, time, all its cache headers), then the counts."""
    verdicts = [cache_hit(hop) if hop else None for hop in result.cache_test]
    with printer.section("Cache Test"):
        for number, (hop, verdict) in enumerate(zip(result.cache_test, verdicts), start=1):
            if hop is None:
                printer.line(f"Request {number}", "failed", status=Status.FAIL)
                continue
            headers = ", ".join(f"{name}: {value}" for name, value in _cache_headers(hop)) or "no cache headers"
            printer.line(f"Request {number}", f"{VERDICT_TEXT[verdict]}  ({hop.ttfb_ms} ms)  {headers}",
                         status=_cache_status(verdict))
        hits, total = verdicts.count(True), len(verdicts)
        repeats = verdicts[1:]  # after the first request, a working cache should answer every time
        printer.line("Hits", f"{hits} of {total} requests served from cache ({hits * 100 // total}%)",
                     status=Status.OK if hits else Status.WARN)
        printer.line("First request", VERDICT_TEXT[verdicts[0]], status=_cache_status(verdicts[0]))
        printer.line("Repeat hits", f"{repeats.count(True)} of {len(repeats)} after the first request",
                     status=Status.OK if repeats and repeats.count(True) == len(repeats) else Status.WARN)


def _cache_headers(hop: Hop) -> list[tuple[str, str]]:
    return [(name, value) for name, value in hop.headers if name.lower() in CACHE_HEADERS]


def _header_verdict(name: str, value: str) -> bool | None:
    """Good (True) / bad (False) / just information (None) for one cache header."""
    if name.lower() == "x-cache-enabled":
        return value.strip().lower() == "true"
    if name.lower() in CACHE_STATUS_HEADERS:
        return cache_verdict(value)
    return None  # cache-control, age, expires: facts, not verdicts


def _cache_status(verdict: bool | None) -> Status | None:
    """HIT / enabled [+], MISS / disabled [!], no verdict: no marker."""
    if verdict is None:
        return None
    return Status.OK if verdict else Status.WARN


def _cloaking_status(difference: Difference | None) -> Status | None:
    """No marker for the browser baseline; [x] when a profile's view is suspicious, else [+]."""
    if difference is None:
        return None
    if difference.suspicious:
        return Status.FAIL
    return Status.OK


def _status(hop: Hop) -> Status:
    """2xx ok, 3xx info (a redirect isn't a problem), 4xx warn, 5xx fail."""
    if hop.status >= 500:
        return Status.FAIL
    if hop.status >= 400:
        return Status.WARN
    if hop.status >= 300:
        return Status.INFO
    return Status.OK
