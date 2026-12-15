from domainscope.checks.cloaking import PageView, Difference
from domainscope.checks.http import HttpResult, Hop, Image
from domainscope.exceptions import HttpTimeoutError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.printer import Printer
from domainscope.helpers.target import DomainTarget
from domainscope.render.http import render_http

TARGET = DomainTarget("example.com")
REDIRECT = Hop("https://example.com/", 301, "Moved Permanently", 12, pinned=True, location="https://www.example.com/")
FINAL = Hop("https://www.example.com/", 200, "OK", 34,
            headers=(("server", "nginx"), ("x-request-id", "abc"), ("cf-cache-status", "HIT")))


def render(capsys, result, **options) -> list[str]:
    render_http(result, Printer(), **options)
    return capsys.readouterr().out.splitlines()


def test_chain_and_all_final_headers(capsys):
    lines = render(capsys, HttpResult(TARGET, hops=[REDIRECT, FINAL]))
    assert "[*] #0 :: 301 Moved Permanently  https://example.com/  (12 ms)" in lines
    assert "[+] #1 :: 200 OK  https://www.example.com/  (34 ms)" in lines
    assert "    server          :: nginx" in lines and "    x-request-id    :: abc" in lines
    assert "\n".join(lines).count("Response Headers") == 1  # only the final response


def test_verbose_shows_every_hops_headers(capsys):
    text = "\n".join(render(capsys, HttpResult(TARGET, hops=[REDIRECT, FINAL]), verbosity=1))
    assert text.count("Response Headers") == 2


def test_cache_test_replaces_the_header_sections(capsys):
    text = "\n".join(render(capsys, HttpResult(TARGET, hops=[FINAL], cache_test=(FINAL,))))
    assert "Response Headers" not in text


def test_status_code_only(capsys):
    from domainscope.render.http import render_http_status
    render_http_status(HttpResult(TARGET, hops=[REDIRECT, FINAL]), Printer())
    lines = [line.rstrip() for line in capsys.readouterr().out.splitlines()]
    assert "[*] #0 :: 301 Moved Permanently  https://example.com/" in lines
    assert not any("nginx" in line for line in lines)


def test_pinned_marks_hops_that_left_the_ip(capsys):
    text = "\n".join(render(capsys, HttpResult(TARGET, pinned_ip="192.0.2.1", hops=[REDIRECT, FINAL])))
    assert "(12 ms)  [not pinned]" not in text
    assert "(34 ms)  [not pinned]" in text
    assert "Pinned IP :: 192.0.2.1" in text


def test_error_codes_get_markers(capsys):
    lines = render(capsys, HttpResult(TARGET, hops=[Hop("https://example.com/", 503, "Service Unavailable", 5)]))
    assert "[x] #0 :: 503 Service Unavailable  https://example.com/  (5 ms)" in lines


def test_failed_first_request_prints_only_findings(capsys):
    finding = Finding(Severity.WARNING, "HTTP_FAILED", "timed out")
    text = "\n".join(render(capsys, HttpResult(TARGET, error=HttpTimeoutError("x"), findings=[finding])))
    assert "HTTP_FAILED" in text and "Redirect Chain" not in text


def test_page_content_shows_problems_and_all_images_with_verbose(capsys):
    result = HttpResult(TARGET, hops=[FINAL], mixed_content=("http://cdn.test/app.js",),
                        images=(Image("https://example.com/ok.png", ok=True),
                                Image("https://example.com/x.png", ok=False, problem="404 Not Found")))
    lines = render(capsys, result)
    assert "[!] Mixed content :: http://cdn.test/app.js" in lines
    assert "[x] Image         :: https://example.com/x.png  (404 Not Found)" in lines
    assert not any("ok.png" in line for line in lines)

    assert any("[+] Image" in line and "ok.png" in line for line in render(capsys, result, verbosity=1))


def test_cloaking_section(capsys):
    result = HttpResult(TARGET, hops=[FINAL],
                        views=(PageView("Browser", "https://example.com/", 200),
                               PageView("Googlebot", "https://example.com/", 200)),
                        differences=(Difference("Googlebot", extra_spam_words=("casino",)),))
    lines = render(capsys, result)
    assert "    Browser   :: 200  https://example.com/" in lines
    assert "[x] Googlebot :: 200  https://example.com/  spam words: casino" in lines
    assert any("no finding doesn't prove" in line for line in lines)


def test_cache_section_marks_hits_and_misses(capsys):
    final = Hop("https://example.com/", 200, "OK", 5, headers=(
        ("x-proxy-cache", "MISS"), ("cf-cache-status", "HIT"), ("x-cache-enabled", "True"),
        ("cache-control", "max-age=600"), ("server", "nginx")))
    lines = render(capsys, HttpResult(TARGET, hops=[final]))
    assert "[!] x-proxy-cache   :: MISS" in lines
    assert "[+] cf-cache-status :: HIT" in lines
    assert "[+] x-cache-enabled :: True" in lines
    assert "    cache-control   :: max-age=600" in lines  # a fact, no marker


def test_no_cache_headers_is_said(capsys):
    lines = render(capsys, HttpResult(TARGET, hops=[Hop("https://example.com/", 200, "OK", 5)]))
    assert "[-] Cache headers :: none sent" in lines


def test_cache_test_rows_and_counts(capsys):
    def probe(verdict, ms):
        return Hop("https://www.example.com/", 200, "OK", ms, headers=(("x-proxy-cache", verdict), ("age", "3")))
    result = HttpResult(TARGET, hops=[FINAL], cache_test=(probe("MISS", 120), probe("HIT", 8), probe("HIT", 9), None))
    lines = render(capsys, result)
    assert "[!] Request 1     :: MISS  (120 ms)  x-proxy-cache: MISS, age: 3" in lines
    assert "[+] Request 2     :: HIT  (8 ms)  x-proxy-cache: HIT, age: 3" in lines
    assert "[x] Request 4     :: failed" in lines
    assert "[+] Hits          :: 2 of 4 requests served from cache (50%)" in lines
    assert "[!] First request :: MISS" in lines
    assert "[!] Repeat hits   :: 2 of 3 after the first request" in lines


def test_redirects_rows_and_markers(capsys):
    from domainscope.checks.http import Entry
    entries = (
        Entry("http://example.com/", (Hop("http://example.com/", 301, "Moved", 3), FINAL)),
        Entry("http://www.example.com/", (Hop("http://www.example.com/", 200, "OK", 3),)),
        Entry("https://www.example.com/", error="no route"),
    )
    lines = render(capsys, HttpResult(TARGET, hops=[FINAL], entries=entries))
    assert any(line.startswith("[+] http://example.com/") and line.endswith("200 https://www.example.com/  (1 redirect)")
               for line in lines)
    assert any(line.startswith("[!] http://www.example.com/") for line in lines)  # stays on http
    assert any(line.startswith("[x] https://www.example.com/") and line.endswith("failed: no route") for line in lines)
    verbose = "\n".join(render(capsys, HttpResult(TARGET, hops=[FINAL], entries=entries[:1]), verbosity=1))
    assert "301 http://example.com/  ->  200" in verbose  # long rows wrap, so only the start is checked


def test_headers_only_shows_every_hop_and_nothing_else(capsys):
    from domainscope.render.http import render_http_headers
    first = Hop("http://example.com/", 301, "Moved Permanently", 5, headers=(("location", "https://example.com/"),))
    result = HttpResult(TARGET, hops=[first, FINAL])
    render_http_headers(result, Printer())
    out = capsys.readouterr().out
    assert out.count("Response Headers") == 2
    assert "301 Moved Permanently  http://example.com/" in out and "location" in out
    assert "Cache" not in out and "Redirect Chain" not in out
