# Domain Scope Rewrite — Project Brief

## Context

There is an existing project at `https://github.com/Nuksyn/scope` — a Python CLI tool, now named **Domain Scope** (see "Naming" below), built for web-hosting support recon (DNS, SSL, WHOIS, HTTP/CDN checks on customer domains). It works, but it has a long list of structural and correctness bugs (functions mixing lookup/flag-logic/printing together, inconsistent domain-input handling, silent failures, an unsafe auto-updater, etc.).

**We are not patching this project. We are rewriting it from scratch**, keeping the intent (a fast CLI recon tool for a support engineer's daily domain/network diagnostics) but replacing the architecture entirely.

## Naming

- The tool is **Domain Scope**. Python package: `domainscope` (`src/domainscope/`). CLI command: `scope` (same as the original tool, e.g. `scope dns example.com`).
- **No references to any specific hosting provider or employer**, anywhere: not in the tool's name, package/module names, CLI command, User-Agent, user-facing output, docs, or this file.
- HTTP User-Agent: tool name + version, e.g. `DomainScope/0.3.0`, overridable with `user_agent` in the TOML config (set once per run by the CLI via `helpers/http.set_user_agent`). `--cloaking` sends its own visitor User-Agents.

## Who does what

- **Claude writes the code**: production modules and their tests. The user reviews, runs and approves each piece. Claude explains what it wrote (briefly) so the user understands how the parts connect.
- When a new library or pattern is needed, Claude may first create a **small, runnable demo script** so the user sees the library's behavior firsthand (e.g. what a `dnspython` `NoAnswer` exception actually looks like), then writes the real version.
- **Demo files, when made, go in `sandbox/<library>_demos/`** (grouped by the library they mainly demonstrate, e.g. `sandbox/rich_demos/`; gitignored, never committed):
  - `<library>_demo.py` — the **terminal** version: Claude gives the exact commands to run and what to look for in the output.
  - `<library>_debug.py` — the **PyCharm** version: runs with the plain Run/Debug button, no arguments or setup needed (hardcoded inputs/scenarios), with suggested breakpoint spots.
  - Never name them `test_*.py`: they hit the real network and are not pytest tests (real tests live in `tests/`).
- Claude keeps asking clarifying/design questions when scope or intent is ambiguous, rather than guessing and building the wrong thing.
- **Keep answers very brief** — short and to the point; expand only when asked.
- **One file/feature at a time:** before starting a feature or file, Claude gives a short overview of its steps (what each does and why in that order), with a "you are here" marker when useful. Claude then builds one file (plus its tests), runs the tests, commits, and **moves straight on to the next step without waiting**: it stops only when it has a real question or a decision for the user. The user reviews the commits at their own pace.
- **Proactively explain Python concepts** that appear in the code Claude writes (e.g. `_` vs `__` naming, decorators, generators), briefly.
- **Explain every command Claude asks the user to run**: what each part does, briefly. Never hand over an unexplained one-liner.
- When the user edits code themselves, Claude reviews it and points out any possible optimisation.
- **Don't repeat yourself:** never write the same logic twice. If something already exists (e.g. in `helpers/`), reuse it. When duplication appears, factor it out.
- **Readability is mandatory:** code must be very easy to read, even where advanced techniques are used. That means clear names, small functions and a short comment wherever a technique isn't obvious. If a clever version is harder to read, prefer the plain one. Imports are grouped (stdlib, blank line, third-party, blank line, local), but **not** sorted alphabetically within a group.
- **Keep this file current.** Whenever the user states a preference or settles a decision (including items under "Still open"), Claude updates the relevant section of this file right away — moving resolved items out of "Still open", replacing outdated statements rather than appending contradictions — and briefly tells the user what changed. Preferences that are personal or must not appear in the public repo go to Claude's local memory instead.

## Architecture principles

- **OOP wherever it makes sense** — this is a hard priority for this rewrite, not a nice-to-have. Prefer classes with methods and typed state over standalone functions passing large parameter lists, wherever the domain naturally supports it.
- **Layered separation, strictly enforced:**
  1. **Typer CLI commands** — parse arguments, validate flag combinations, call into objects. No lookup logic, no printing logic.
  2. **Domain-object methods** — the actual work (network calls, parsing). Never print. Never raise raw library exceptions — catch and re-raise as project-specific exceptions. Always return a typed **dataclass** result, never `None` or a bare bool, and put failures in an `.error` field on that dataclass rather than raising past the method boundary (so one failed check never stops the others). Every result also carries a list of `Finding` objects (see "Findings layer").
  3. **Render functions/classes** — take a result dataclass (+ verbosity level) and produce the terminal output. This is the *only* layer allowed to touch Rich/console output. There are two render paths: the Rich terminal output, and `--json` (machine-readable, including findings).
- **`src/` layout**, `pyproject.toml`-based project, not a flat script folder.
- **Custom exception hierarchy** — one base `DomainScopeError`, with specific subclasses per failure type (e.g. `DnsTimeoutError`, `DnsNxDomainError`, `SslHandshakeError`, `WhoisNotFoundError`, `InvalidTargetError`, itself the parent of `InvalidIpError`/`InvalidDomainError`). Each check module catches the underlying library's exceptions and re-raises its own, so `except DomainScopeError` at a boundary reliably covers every anticipated failure — anything else is a genuine bug and should surface as a real traceback, not be silently swallowed.
- **A single, shared input-normalization entry point.** Every command that takes a domain or IP funnels through one `Target.parse()` classmethod, in `helpers/target.py` (`Target` is an abstract base class, `DomainTarget` and `IPTarget` its frozen-dataclass children, each implementing the abstract `host` property: the string checks connect to and echo; called once, inside the relevant object's `__init__`), which: strips/lowercases, strips protocol and path/port, strips leading and trailing dots from the host (e.g. `.example.com` from cookie/nginx notation, `example.com.` from DNS output), converts IDN to punycode, rejects any input containing `@` (e.g. an email address; `urlsplit` would otherwise silently drop the part before it as a username), rejects CIDR ranges (e.g. `1.1.1.0/24`) with `InvalidTargetError` rather than stripping the `/24` as a path, and detects whether the input is actually an IP address (returning a distinct `IPTarget` vs `DomainTarget`, since a bare IP means different things to different checks — e.g. `whois` runs real IP RDAP + PTR on an IP, `dns` rejects/redirects since there's no zone for a bare IP).
- **No caching** — every lookup should hit the network fresh, by explicit decision (the user often re-checks the same domain in one session and wants current data, not a stale cache).
- **Parallel execution for composite commands** — `recon` (and similar) run their sub-checks concurrently via `concurrent.futures.ThreadPoolExecutor`, collecting all results before printing anything (so output stays in a fixed, readable order despite concurrent execution).
- **Always-on error log, no rotation** (by decision): a plain `FileHandler` via the standard `logging` module, in the user log dir — every caught exception is logged with domain + traceback, regardless of verbosity. When the file grows past a size threshold (default 200 MB), the tool warns the user instead of rotating or deleting anything: on every run, at startup, one `[!]` line to stderr with the size and the log path (e.g. `[!] Error log is 214 MB: <path>`). No `--debug` flag for now; that can be added later if needed.
- **Verbosity via counted flags** (`-v`, `-vv`, `-vvv`), read only by the render layer — the underlying check methods always fetch and return full data regardless of verbosity. Default = findings + key facts; `-v` and up = full data.
- **Exit codes:** `0` = OK, `1` = a check failed / problems found, `2` = bad input.
- **External/network-sourced strings must be treated as untrusted** wherever they reach Rich's markup-parsing console output (headers, WHOIS fields, DNS TXT records, etc.) — handled by `Printer`, which builds lines from Rich `Text` objects (never parsed as markup).
- **No root/admin access, ever.** The tool must install and run entirely as a normal user (e.g. on a work Mac without admin rights): user-space install, no `sudo`, no Homebrew, no system-wide writes. Features must avoid anything needing privileges (no raw sockets/`scapy`). Config, logs, and data files live in the user's home directory.
- **Cross-platform: Linux, macOS and Windows.** Every feature must work on all three:
  - Paths use `pathlib`, never hardcoded `/` or `~` strings.
  - Config, log and data directories come from per-OS user directories (e.g. `platformdirs`).
  - **No shelling out to system tools** (`dig`, `whois`, `openssl`, `curl`, `ping`...): pure-Python libraries only.
  - No shell-specific syntax or POSIX-only modules without a fallback.
  - CI runs the tests on all three OSes.
- **Config file in TOML**, user-editable by hand or via an interactive `config` command (arrow-key menu, built with `questionary`) that writes the file back out.

## The "helpers" section

A dedicated shared module/package (e.g. `domainscope/helpers/`) for logic reused across more than one check — this is where things like the target-parsing function, a shared configured **`httpx`** client (timeouts, headers, `verify=False` handling; not `requests`), the logging setup, the config loader, and the section-formatting class (below) live. Individual check modules import from here rather than duplicating small pieces of logic — this is meant to be actively used, not a dumping ground.

## Findings layer (cross-cutting)

- `Finding` and its `Severity` enum live in **`helpers/findings.py`**: a shared, logic-free shape built before any check.
- Every check result dataclass carries a list of **`Finding`** objects:
  - severity: critical / warning / info;
  - a short code, e.g. `DNSSEC_BROKEN`;
  - a plain-language message: what's wrong and what it means.
- The render layer prints **findings first and prominently**; raw data comes after.
- Findings can be hidden: a `show_findings` setting in the TOML config (default `true`) sets the default, and a `--no-findings` flag overrides it for one run. Render layer only (checks always produce findings); `--json` always includes them.
- `recon` applies **correlation rules** across results to surface root causes. Examples:
  - domain on clientHold/serverHold, or expired/in redemption;
  - DNSSEC DS present but the zone is unsigned, or keys mismatched;
  - resolvers disagreeing;
  - cert for a different domain, cert expired or chain incomplete;
  - redirect loop or final 5xx.
- Domain and SSL "expiring soon" are findings (thresholds in config). They're warnings during a normal run, not background monitoring.


## New formatting system (replaces ad hoc `console.print` borders)

The old code hand-writes Unicode border lines (`══════...`) and titles inline, in every check module, with inconsistent spacing and Rich markup easy to get wrong. Replace this with a dedicated formatting class in the helpers module. The original sketch was a header-only `Section` class (superseded by `Printer` below):

```python
class Section:
    def __init__(self, title: str, border_char: str = "─", width: int | None = None):
        ...
    def render(self) -> str:
        # auto-sizes the border to the title length (or a given/terminal width),
        # returns a ready-to-print Rich-formatted string
        ...
```

The point: one object, constructed with a title and a border style, handles its own width/centering/coloring — no check module should ever hand-build a border string again. This should be one of the first pieces built, since every other check's output depends on it.

**Decided scope (expanded beyond headers):** this is a general-purpose output class — **`Printer`, in `helpers/printer.py`** — used by the render layer for everything it prints:
- section headers (left-aligned title, generic — e.g. "SSL Certificate", **never the domain in the border**), the content lines inside a section, and closing/footer lines; content is left-aligned with no extra indent;
- lines in the old tool's **nmap style**: `[+]` ok / `[!]` warn / `[x]` fail / `[-]` negative/absent / `[*]` info, then `label :: value` — **no emoji/unicode icons**. The marker is **optional per line** and used only where a status matters (e.g. a check passed/failed); plain data lists (e.g. HTTP response headers) have no markers. The empty marker column is kept even when no row has a marker, which gives unmarked rows a one-space indent (deliberate, the user likes it);
- info lines are laid out with **Rich `Table.grid`** (label column auto-sized, long values wrap inside the value column) instead of fixed-width `:<N` padding;
- **automatic marker selection** when requested, via `Status.from_bool(value)` (a classmethod on the enum: `True` → `OK`, `False` → `FAIL`), and findings via `Status.from_severity(severity)` (`CRITICAL` → `FAIL`, `WARNING` → `WARN`, `INFO` → `INFO`), so checks never deal with markers; `line()` itself only takes an explicit status or none. Domain thresholds (e.g. days-to-expiry) are renderer helpers that return a `Status`;
- colours from a named palette (the old tool's palette as a starting point; can be changed freely);
- input echo: one `[*] Target :: example.com` line, printed **once per run, above the first section** (never repeated per section). It shows the parsed (normalised) target; for `recon` the target is parsed once and the same object is shared by all sub-checks;
- **optional prompt support** in the `[?] Question` style (Rich `Prompt`/`Confirm`), meant for the `config` setup wizard, not for normal check output;
- escapes all values by default (untrusted network data), so markup injection / `MarkupError` can't happen;
- width: the **whole output** (header, rows and footer) has one fixed width, a constant of 90 columns, shrinking to the terminal width when the terminal is narrower.

**Decided design:**
- Status is an **`Enum`** (e.g. `Status.OK`, `.WARN`, `.FAIL`, `.ABSENT`, `.INFO`), never plain strings.
- The printer only *displays* a status; **domain thresholds** (e.g. SSL "< 14 days = warn") live with the relevant check/renderer. Generic bool → `[+]`/`[x]` is fine in the printer.
- Colours are named styles in a Rich **`Theme`** (e.g. `"ok"`, `"label"`), not hex codes in strings — later loadable from the TOML config.
- Lines are built with Rich **`Text`** objects, so untrusted data is safe by construction (no reliance on remembering `escape()`).
- **`Printer` creates and owns its own `Console`** (no console injection) and has one job: printing. Tests capture its output with pytest's `capsys` instead.
- Sections are a **context manager**: `with printer.section("SSL Certificate"): ...` resets the rows on enter; `printer.line(label, value, status=None)` only **collects** a row `(status, label, value)`, and the section's grid (header, aligned rows, footer) is printed together when the `with` block ends — a grid needs all rows to size its columns. Internally, `section()` calls small private helpers, `_header(title)` and `_footer()`. The header looks like `════ Title ═════…`: the `═` lead-in and the line are in the `"header"` style and only the title is in the `"title"` style (mint green). The footer is a `═` rule in `"header"`, followed by one blank line to separate sections. **Fixed width:** the console itself is capped at the width constant (90) in `__init__`, so header, rows and footer all share it. It's never wider than the terminal, and never fitted to the content. The header always starts with the `═` lead-in, never with the title.
Prototype of the building blocks: `sandbox/rich_demos/printer_demo.py`.

## Command structure (final short names)

| Command | Purpose |
|---|---|
| `whois` | RDAP-first (own code: IANA bootstrap lists → registry, on the shared httpx client; no RDAP library) + classic WHOIS fallback (port 43, raw text shown as rows, not parsed). A subdomain is retried label by label down to two labels (`www.example.com` → `example.com`). Expiry warning threshold: `domain_expiry_warn_days` in the config (default 30). Domain availability detection (404 → available; `pendingDelete`/`redemptionPeriod` → not yet; otherwise registered, with raw EPP status codes shown). On an IP: IP RDAP (org/netblock/abuse contact) + PTR as a bonus line. |
| `dns` | A/AAAA/CNAME/MX/NS/TXT/DS/CAA by default, empty types silently omitted. Values shown dig-style (TXT keeps its quotes, names keep the trailing dot). `--type` queries any record type (dig replacement), so the DNS code is generic over record types rather than hardcoding the list. `--trace` (built): iterative resolution from the root via `helpers/trace.py` `DnsTracer` (reusable: DNSSEC builds on it): IPv4 root hints, no RD flag, glue first then a normal lookup for glueless nameservers, up to 3 servers per zone, TCP on truncation, max 10 steps; traces the first `--type` (default A); doesn't chase CNAMEs (as dig). `--propagation` (built): the same `--type`s (default A) from the local resolver + Google, Cloudflare, Quad9, OpenDNS in parallel; values compared sorted, TTL ignored, failed lookups not counted; differences → `DNS_RESOLVERS_DISAGREE` (**info**, since CDNs/geo-DNS differ by design), odd answers marked `[!]`. Authoritative servers aren't asked (CNAME chains across zones would give false differences; `--trace` shows the authoritative answer). `--dnssec` (built, `helpers/dnssec.py` `DnssecChain` on top of `DnsTracer`): per zone from the root, the parent's DS (signed by the parent) must match a DNSKEY, and the DNSKEY set must be self-signed; asked directly at each zone's nameservers (`udp_with_fallback`, DO bit); root trust anchors (KSK-2017, KSK-2024) hardcoded; stops at the first insecure/bogus zone; shown as a tree, `-v` adds DS/DNSKEY. Findings: `DNSSEC_BROKEN` (critical), `DNSSEC_UNSIGNED` (info), `DNSSEC_CHECK_FAILED`. The final record's own RRSIG isn't checked (the key chain is what breaks in practice). `--trace`, `--propagation` and `--dnssec` exclude each other. `--resolver` (built; also on `ptr` and `email`, incl. its blocklist lookups): ask one resolver instead of the machine's own, like `dig @8.8.8.8`: an IP or google/cloudflare/quad9/opendns (`local` = own); the `resolver` config setting is the default, the flag overrides it. Not allowed with `--trace`/`--propagation`/`--dnssec` (they pick their own servers; the setting is ignored there). `http`/`ssl`/`port` resolve via the OS, so it doesn't apply to them (use `--ip`). The normal `dns` output shows `[*] Resolver :: <ip>` when one is chosen. Also handles DNSSEC validation, SOA serial + per-record TTL, multi-resolver propagation check. Fixed, accurate NXDOMAIN messaging (NXDOMAIN ≠ "domain doesn't exist"). Delegation-consistency check (registry NS vs. authoritative NS + glue records) — parked, revisit later. |
| `ssl` | Cipher/expiry/issuer/SANs. Fixed empty-cert-on-verify-failure bug (via `cryptography`, using `getpeercert(binary_form=True)`), timezone-correct expiry math, no crash on timeout/fallback failure. Adds chain-of-trust completeness check and SNI cert-mismatch check. `--ip` pinning: connect to a given IP while using the domain for SNI and verification. Certificates on non-web ports (`--port`, e.g. 465/993/995) and via SMTP STARTTLS (automatic on 25/587; own small SMTP exchange, not `smtplib`, so `--ip` keeps the domain as SNI). Trust is checked against **`certifi`** (same CA list on every OS; macOS python.org builds have no usable system store). Expiry warning threshold: `ssl_expiry_warn_days` in the config (default 14). OCSP stapling check — no decision yet. |
| `http` | (was `curlparse`/`http_probe`) Starts at `https://<target>/`; every hop shown with status and TTFB (headers received, via `stream=True`); key headers by default, all with `-v`. With `--ip`, a redirect to another host is **followed via normal DNS and flagged** (`[not pinned]` + `HTTP_LEFT_PINNED_IP` info finding). Tests use `httpx.MockTransport` (no `respx`/`pytest-httpx`). Page checks run on the final 2xx HTML page (body capped at 5 MB): mixed content = `http://` URLs in resource tags (`<link>` only for stylesheet/icon/preload), broken images = up to 50 `<img>` (src, or data-src for lazy loading) fetched in parallel, each must be 200 with an `image/*` content type. `--redirects` (built): also follows the entry points http://host/, https://host/, http://twin/, https://twin/ (twin = `www.` added or removed; an IP has no twin) in parallel, each to its end (`Entry`: start, hops, error); `HTTP_NO_HTTPS_REDIRECT` (warning) when http:// ends on a working http:// page, `HTTP_REDIRECTS_DIFFER` (info) when working entries end on different host+path (scheme ignored). A failed entry is shown `[x]`, no finding. `-v` shows every hop. With `--ip`, only the target's own host is pinned. Cache (built): a Cache section on every run shows the final response's cache headers: status headers of any cache/CDN (`CACHE_STATUS_HEADERS`: x-proxy-cache, x-cache, cf-cache-status, cache-status, x-litespeed-cache…) marked `[+]` HIT / `[!]` MISS-BYPASS-EXPIRED-DYNAMIC (`cache_verdict()`), `x-cache-enabled` True `[+]` / False `[!]`, and cache-control/age/expires without markers; none → `[-] none sent`. Opt-in `--cache-test` (as the old tool): 10 more GETs of the final URL (pinned with `--ip`), each HIT/MISS/none; score `N of 10 (%)`, `-v` lists each; 0 hits → `HTTP_NOT_CACHED` (info). Status/headers/UF-PHP detection, working `--redirects`, real TTFB, redirect-loop detection. Adds mixed-content check and broken/missing-image detection (via BeautifulSoup4, with `data-src` lazy-load fallback and content-type verification). Built on **httpx**. `--ip` pinning: request the IP with the domain in the `Host` header and httpx's `sni_hostname` request extension. **Never monkeypatch `socket.getaddrinfo`** (process-wide, breaks parallel checks in `recon`). Redirects followed manually (`follow_redirects=False` + own loop); with `--ip`, hops on the same host stay pinned, and the output makes the pinned IP obvious. SEO-spam / cloaking detection: fetch as Googlebot vs. a normal browser and compare content (injected spam links/keywords); fetch with a Google search `Referer` + mobile UA to catch redirects shown only to search visitors. Built as opt-in `--cloaking` (3 extra fetches): compares only stable signals with the browser view (final redirect site, link domains, spam words from a built-in list), so tokens/ads don't trigger it; ≥3 extra link domains needed (fewer is noise). Always prints a note that IP-verifying malware can't be caught, so a clean result is never proof. Live test plan: a small deliberately-cloaking PHP page on the user's own hosting. |
| `ptr` | Own top-level command (previously a broken `dns` flag requiring a dummy domain). IPv4 and IPv6 (`dnspython` builds both `in-addr.arpa` and `ip6.arpa` reverse names). |
| `port` | TCP reachability (open/closed/filtered) with banner grabbing. Tests **IPv4** when the host has an A record (predictable across machines; most firewall tickets are IPv4), else its IPv6 address; a `-6` option only if ever needed. `scope port <target> [PORTS...] [--preset NAME]` (`--preset` repeatable; ports and presets combine, repeats dropped, given order kept; neither → `web`). Presets: `web` (80, 443, 8080, 8443; 8080/8443 = alternative HTTP/HTTPS), `cpanel` (2082, 2083, 2086, 2087, 2095, 2096, 2077, 2078), `plesk` (8443, 8880, 8447), `directadmin` (2222), `dns` (53, 853; TCP only), `mail` (25, 465, 587, 2525, 110, 995, 143, 993, 4190), `ssh-ftp` (22, 21, 990), `db` (3306, 5432, 1433, 27017, 6379), `remote` (3389, 5900), `all` (every port above, once). The host is resolved once (first address) so every port is tested on the same IP, shown in the output. Refused → closed, timeout/other network error → filtered (reason shown with `-v`); 5 s connect timeout, ports tested in parallel. Banner: first line of what the service sends by itself within 1.5 s (SSH/FTP/SMTP/POP3/IMAP). Closed/filtered ports are data, not findings (exit 0); only a failed lookup is a finding (`PORT_LOOKUP_FAILED`, exit 1). Port labels show a well-known service name (display only). |
| `email` | Full SPF/DKIM/DMARC validation (chain/lookup-limit aware, not just presence) + multi-DNSBL blocklist check. DKIM, first version: try a **fixed list of common selectors** kept in a bundled TOML data file the user edits by hand (adds selectors as they meet them at work): one `[[selector]]` table each, with `name`, `provider` and optional `cname_suffixes`. Each found key is marked **confirmed** (its CNAME target ends in a listed suffix), **consistent** (MX/SPF point to the same provider) or **name only**. Only a real email's `DKIM-Signature` header (`s=`, `d=`) is definitive; the tool can't see that. A wildcard `*._domainkey` is detected with a probe selector, so it isn't reported as a key at every name. Blocklists (`helpers/dnsbl.py`): the IPv4s of the first 3 MX hosts on 6 free lists (Spamhaus ZEN, SpamCop, Barracuda, UCEPROTECT L1, PSBL, Mailspike; SORBS dropped, shut down 2024); Spamhaus's 127.255.255.x "refused" answers (public resolvers) count as errors, not listings. SPF lookups are counted recursively (include/redirect/a/mx/ptr/exists), limit 10. |
| `recon` | Fast composite: `whois` + `dns` (base records) + `ssl` + `http`, run in parallel. Replaces the old, buggy `all` command. Applies the correlation rules (see "Findings layer"). Domains only (an IP is exit 2). Output: one Findings section for everything (root causes first), then each check's data without its own findings; the exit code counts every check's findings. Correlation rules built so far: registration problem (available/hold/expired/redemption/pending delete) + DNS or site failure → `RECON_REGISTRATION_BLOCKS_SITE`; no A/AAAA/CNAME + site failure → `RECON_NO_ADDRESS`; untrusted cert + HTTP failure → `RECON_CERT_BREAKS_SITE`. Still to add when their data exists: DNSSEC (DNSKEY/validation), resolver disagreement (propagation). |
| `deepscan` | Slower composite (built): `recon` + `dns --dnssec` + `dns --propagation` for A, MX and SOA (the SOA serial shows an unpropagated zone change) + `email`, the four in parallel. One Findings section for everything (recon root causes first), then each part; exit code counts every part. Domains only. |
| `config` | Interactive TOML config editor (built, `helpers/wizard.py` `ConfigWizard`): an arrow-key menu via `questionary` lists each setting with its value; booleans get yes/no, numbers a digits-only prompt, text a text prompt; "Save and exit" writes the file (`Config.save`: every setting, flat TOML, so comments in a hand-edited file are lost), "Quit without saving"/Ctrl+C writes nothing. |

Man page: `src/domainscope/data/scope.1` (hand-written roff, shipped inside the package; `install.sh` copies it to `~/.local/share/man/man1/`, so `man scope` works; in the repo view it with `man ./src/domainscope/data/scope.1`). Its EXAMPLES section has one example per common task, grouped by area. `tests/test_manpage.py` fails when a command or port preset is missing from it, so update it with every new command/preset.

Shared flags, on every check command (after the command: `scope dns x -v`): `--json` (machine-readable output, a separate render path, always includes findings, same exit codes), `-v`/`-vv`/`-vvv` and `--no-findings`. `scope --version` (an eager option on the `@app.callback()`), not a `version` command. The version is read from the installed package metadata (`importlib.metadata`), so `pyproject.toml` is the single source of truth.

## Explicitly out of scope (decided during planning, don't reintroduce without asking)

REPL mode, batch/bulk domain input, caching, expiry watch/alerting, diff/history mode, side-by-side domain comparison, WordPress/CMS fingerprinting, SMTP deep check, exposed-sensitive-file scanner, server software fingerprinting, CORS header check, domain-transfer-readiness check, datacenter/region confirmation, headless-browser/JS-error checks, mypy/static typing (for now), auto-formatting tools (for now), authoritative-nameserver-consistency check (propagation check covers this), www/apex consistency check (except what `http --redirects` shows), explicit domain-age surfacing, typosquat/similar-domain check, `rep` / Google Safe Browsing reputation check (dropped: needs an API key), `ping`, `troute`, `le-status`, `tld` (commands removed), TLS/HTTP protocol version checks, ASN-based lookups, any "hosted with us / not with us" check (this is a generic domain tool, not tied to one hosting company). Docker (not used in this project: no containers, test lab or images). Provider detection data file (`ProviderRegistry`: DNS/mail/parking/website-builder patterns, provider-based DKIM selectors, autodiscover), cloud/crawler IP range lists (`CloudIpMatcher`, crawler verification) and CDN detection, which depended on them; removed by the user. `geo` (GeoLite2 + self-hosted API) and the data-status command: scratched for now. Resolver identity (showing which resolver the machine really uses): dropped in favour of `--resolver`.

## Packaging and portability

- Must work on Windows, macOS and Linux **without admin rights and without Homebrew**.
- Standard `pyproject.toml` packaging from day one:
  - console-script entry point in `[project.scripts]`;
  - bundled files via `importlib.resources` (no `__file__` path tricks);
  - all user files (config, logs, data) via `platformdirs`;
  - version read with `importlib.metadata`;
  - `requires-python = ">=3.13"`: CI tests 3.13 and every newer stable version, so nothing older is claimed.
- Develop with an editable install (`pip install -e .`).
- **`install.sh`** (built; macOS and Linux, never as root): installs uv into `~/.local/bin` if missing (uv's official installer, told not to edit startup files), then `uv tool install --reinstall --force` from GitHub's `archive/<ref>.tar.gz` (no git needed: on macOS git can require the Xcode tools; `SCOPE_REF` picks the branch/tag, default `master`; `SCOPE_SOURCE` overrides). Appends one marked `export PATH="$PATH:$HOME/.local/bin"` line to `~/.zshrc` or `~/.bashrc` (by `$SHELL`), once, never rewriting existing PATH lines; for bash, makes the login file (first of `.bash_profile`/`.bash_login`/`.profile`, else a new `.bash_profile`) load `.bashrc`. Tab completion via Typer's `--install-completion`, started from `$SHELL` so Typer detects the right shell. Man page copied from the installed package (read with the tool's own Python, `$(uv tool dir)/domainscope/bin/python`) to `~/.local/share/man/man1/scope.1`; `man` finds it because `~/.local/bin` is on PATH (no MANPATH edit). Re-running it updates. Tested by `tests/test_install_script.py` (fake uv, temp home; skipped on Windows).
- **Install method, decided at release:** `uv tool install` as the primary path (user-level, can download its own Python), `pipx` compatible, PyInstaller binaries as a fallback if uv is blocked. Requires one test on a real locked-down machine. Later, a CI matrix (Windows/macOS/Linux) tests installation automatically.

## Git / repository workflow

- **Same repository as the existing `Nuksyn/scope` project** — this is a from-scratch architectural rewrite of the same tool, not a fork or a new identity, so the repo, its history, and the old bug-list context stay valuable even though the old code isn't being built on.
- **Freeze the old code first**: `git tag v0.2.0-legacy` on the current `master`, pushed, before any rewrite work starts — this guarantees the old working tool is always recoverable via `git checkout v0.2.0-legacy`, independent of how far the rewrite progresses.
- **All rewrite work happens on a branch** (e.g. `v2-rewrite`), not directly on `master`, so `master` isn't left in a half-broken state while the rewrite is in progress.
- **Merge back to `master` with a regular `git merge`** (not squash) once the rewrite is usable — this preserves each commit's original date, which also matters for GitHub's contribution graph: only commits on the default branch (or `gh-pages`) count toward it, and a squash merge would collapse the whole branch's work into a single commit dated the merge day, losing the graph's reflection of the actual work timeline. A plain merge retroactively fills in the graph with the real commit dates once merged.
- **Claude commits automatically** after each finished, tested step, one commit per step, under the user's git identity. **No Claude attribution**: no `Co-Authored-By` line or any other mention of Claude in commit messages. **Pushes stay with the user**: Claude never runs `git push`.
- Before working unattended on a batch of steps, Claude first tells the user, briefly, what it plans to build.
- Tag the merged result (e.g. `v0.3.0`) once it lands on `master`.
- Before committing on the branch, confirm `git config user.email` matches a **verified email on the GitHub account** — commits with an unverified/mismatched email silently don't count toward the contribution graph, and this is easiest to fix before many commits pile up under the wrong email.

## Tests belong in the repo

- **Every production file gets its pytest tests as soon as the file is complete**, before moving on to the next one: `tests/test_<module>.py`. Claude writes them alongside the file and runs them; the user reviews. Tests must run in GitHub Actions, which means:
  - no real network;
  - no terminal-size or OS assumptions;
  - passing on Linux, macOS and Windows.
- CI runs on every push and pull request (Claude wrote the workflow; the user doesn't want to write it, but wants to understand it: walk through `tests.yml` and the first run together when the user first pushes):
  - a tracked **pre-commit hook** in `.githooks/` runs pytest and blocks the commit on failure (enable once per clone: `git config core.hooksPath .githooks`);
  - **GitHub Actions** (`.github/workflows/tests.yml`) runs pytest on Linux, macOS and Windows × Python 3.13, 3.14, 3.15 (add new stable versions as they come out);
  - a **branch protection** rule on `master` requires all those CI jobs to pass, admins included.
- `tests/` sits alongside `src/`, not inside it (`pytest` finds it automatically).
- **Test style: pytest is the main framework.** For practice, roughly 1 in 8 test files (a 7:1 ratio) is written in `unittest` style (`TestCase`, `setUp`, `self.assert*`); pytest runs both. Claude suggests which file gets the unittest treatment.
- **Mocking: `unittest.mock`** (`patch` + `return_value`/`side_effect`) for dns, ssl, whois and every other network call. Reconsider a dedicated httpx mocker (`respx` or `pytest-httpx`) when building `http`. No `vcr.py`/recorded cassettes (they'd commit real response data).
- Patch style: prefer `@patch(...)` decorators; use `with patch(...)` only when part of a test must stay unpatched.
- Any fixture/mock data a test needs (sample DNS responses, fake WHOIS records) is committed too — a test with no fixture to replay against is useless in CI. Scrub any real secrets/customer data from it before committing — it becomes permanent repo history once pushed.
- Not committed: test run artifacts (`.pytest_cache/`, `__pycache__/`, `.coverage`, `htmlcov/`) — add these to `.gitignore` alongside the existing `__pycache__/` entry.

## Still open — needs a decision before building the relevant piece

- Nameserver redundancy/diversity check — no preference given yet
- OCSP stapling check inclusion
- Abstract base classes (e.g. `BaseCheck`, `BaseResult`, `BaseRenderer`) — to discuss later
- SRV records in `dns`: include or not
