from domainscope.checks.cloaking import Difference
from domainscope.checks.http import HttpResult, Hop
from domainscope.helpers.printer import Printer, Status
from domainscope.render.findings import render_findings

# Shown without -v: the headers that answer "who serves this, and is it cached?"
KEY_HEADERS = ("server", "content-type", "cache-control", "age", "x-cache", "cf-cache-status",
               "x-proxy-cache", "via", "x-powered-by")


def render_http(result: HttpResult, printer: Printer,
                verbosity: int = 0, show_findings: bool = True) -> None:
    """Print an HttpResult: findings, the redirect chain, then the final response's headers."""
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

    final = result.hops[-1]
    headers = [(name, value) for name, value in final.headers if verbosity >= 1 or name.lower() in KEY_HEADERS]
    if headers:
        with printer.section("Response Headers"):
            for name, value in headers:
                printer.line(name, value)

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
