
from importlib.metadata import version
from ipaddress import ip_address
import os
import sys

import typer

from domainscope.checks.deepscan import DeepScanCheck
from domainscope.checks.dns import DnsCheck, DEFAULT_TYPES
from domainscope.checks.http import HttpCheck
from domainscope.checks.port import PortCheck, PRESETS, parse_ports
from domainscope.checks.ptr import PtrCheck
from domainscope.checks.recon import ReconCheck
from domainscope.checks.ssl import SslCheck
from domainscope.checks.whois import DomainWhoisCheck, IpWhoisCheck
from domainscope.exceptions import InvalidTargetError, InvalidRecordTypeError, ConfigError, ConnectError, BrowserError
from domainscope.helpers.browser import PinnedBrowser
from domainscope.helpers.config import Config, default_config_path
from domainscope.helpers.connect import Connection, run_session, TLS_PORTS, CONNECT_TIMEOUT_SECONDS, IDLE_SECONDS
from domainscope.helpers.findings import Severity
from domainscope.helpers.http import set_user_agent, set_timeout, TIMEOUT_SECONDS
from domainscope.helpers.log import default_log_path, setup_logging, size_warning
from domainscope.helpers.printer import Printer, Status
from domainscope.helpers.resolver import nameserver_for
from domainscope.helpers.update import UpdateChecker, default_stamp_path
from domainscope.helpers.wizard import ConfigWizard
from domainscope.helpers.target import Target, IPTarget
from domainscope.render.deepscan import render_deepscan
from domainscope.render.dns import render_dns
from domainscope.render.http import render_http, render_http_headers, render_http_status
from domainscope.render.json import render_json
from domainscope.render.port import render_port
from domainscope.render.ptr import render_ptr
from domainscope.render.recon import render_recon
from domainscope.render.ssl import render_ssl
from domainscope.render.whois import render_domain_whois, render_ip_whois

app = typer.Typer(invoke_without_command=True)  # plain `scope` reaches main(), which shows the logo + help

# A magnifying glass, shown above the help when `scope` runs without a command.
LOGO = r"""
  _____  _____ ____  _____  ______
 / ____|/ ____/ __ \|  __ \|  ____|
| (___ | |   | |  | | |__) | |__
 \___ \| |   | |  | |  ___/|  __|
 ____) | |___| |__| | |    | |____
|_____/ \_____\____/|_|    |______|
"""
LOGO_SUBTITLE = "      reconnaissance tool  v{version}\n"


def _version_callback(value: bool):
    if value:
        print(f"Domain Scope {version('domainscope')}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    show_version: bool = typer.Option(
        False, "--version", "-V", callback=_version_callback, is_eager=True,
        help="Show the version and exit.")):
    """Domain Scoping Tool, offering a variety of utilities helping
    the system administrator or hosting engineer/technician"""
    if ctx.invoked_subcommand is None:
        Printer().banner(LOGO, LOGO_SUBTITLE.format(version=version("domainscope")))
        typer.echo(ctx.get_help())
        raise typer.Exit()
    log_path = default_log_path()
    setup_logging(log_path)
    warning = size_warning(log_path)
    if warning:
        typer.echo(warning, err=True)  # stderr, so it never mixes into the command's output
    try:
        ctx.obj = Config.load(default_config_path())  # ctx.obj is how Typer hands it to the command
    except ConfigError as e:
        typer.echo(f"[x] Config error: {e}", err=True)
        raise typer.Exit(2)
    set_user_agent(ctx.obj.user_agent)
    if ctx.obj.check_updates and ctx.invoked_subcommand != "update" and UpdateChecker.due(default_stamp_path()):
        newer = UpdateChecker().newer()
        if newer:
            typer.echo(f"[!] Domain Scope {newer} is available: run scope update", err=True)  # stderr: --json stays clean




# Options every check command shares (one definition, reused as each command's default).
VERBOSE = typer.Option(0, "--verbose", "-v", count=True, help="More detail (-v and up).")
FINDINGS = typer.Option(False, "--findings", help="Show the Findings section (what is wrong and what it means).")
JSON = typer.Option(False, "--json", help="Machine-readable output (always includes findings).")
PIN_IP = typer.Option(None, "--ip", help="Connect to this IP, but still send and verify the domain.")
RESOLVER = typer.Option(None, "--resolver",
                        help="Ask this resolver: an IP, or google, cloudflare, quad9, opendns (default: yours).")


def _nameserver(config: Config, choice: str | None) -> str | None:
    """--resolver wins over the `resolver` setting; raises InvalidIpError for a bad value."""
    return nameserver_for(choice if choice is not None else config.resolver)


def _report(config: Config, result, render, verbose: int, show_findings: bool, as_json: bool,
            all_findings=None) -> None:
    """Print the result (terminal or JSON), then exit 1 if any problem was found
    (in `all_findings` when given, e.g. recon's combined list; else in result.findings)."""
    all_findings = result.findings if all_findings is None else all_findings
    problems = [finding for finding in all_findings if finding.severity is not Severity.INFO]
    if as_json:
        typer.echo(render_json(result))
    else:
        printer = Printer()
        printer.target(result.target.host)
        show_findings = show_findings or config.show_findings
        render(result, printer, verbosity=verbose, show_findings=show_findings)
        if problems and not show_findings:  # otherwise exit 1 with nothing saying why
            printer.note("Findings", f"{len(problems)} problem(s) found: add --findings to see them", Status.WARN)
    raise typer.Exit(1 if problems else 0)


@app.command()
def dns(
    ctx: typer.Context,
    domain: str = typer.Argument(..., help="Domain or URL to look up."),
    more_types: list[str] | None = typer.Argument(None, help="More record types, e.g. -t ns a mx.", show_default=False),
    record_types: list[str] | None = typer.Option(
        None, "--type", "-t",
        help="Record types to query: -t ns a mx, -t ns,a or -t NS -t A. Default: the common types + DNSSEC."),
    trace: bool = typer.Option(False, "--trace",
                               help="Resolve step by step from the root servers (the first --type, default A)."),
    propagation: bool = typer.Option(False, "--propagation",
                                     help="Ask your resolver and public ones (Google, Cloudflare, Quad9, OpenDNS) "
                                          "and compare. Default type: A."),
    dnssec: bool = typer.Option(False, "--dnssec", help="Check the DNSSEC chain of trust from the root down."),
    resolver: str | None = RESOLVER,
    verbose: int = VERBOSE,
    findings: bool = FINDINGS,
    as_json: bool = JSON,
):
    """Look up a domain's DNS records (and, with no --type, the DNSSEC chain of trust)."""
    # "-t ns a", "-t ns,a" and "-t ns -t a" all mean the same: the words after the
    # option land in more_types. dict.fromkeys drops repeats but keeps the given order.
    words = [part.strip().upper() for value in (record_types or []) + (more_types or [])
             for part in value.split(",")]
    record_types = list(dict.fromkeys(word for word in words if word))
    try:
        modes = trace + propagation + dnssec  # bools add up as 0/1
        if modes > 1:
            raise typer.BadParameter("use only one of --trace, --propagation, --dnssec")
        if modes and resolver is not None:  # they pick their own servers; the setting is simply not used
            raise typer.BadParameter("--resolver works only for normal lookups, not --trace/--propagation/--dnssec")
        check = DnsCheck(domain, None if modes else _nameserver(ctx.obj, resolver))
        if dnssec:
            result = check.dnssec()
        elif trace:
            result = check.trace(record_types[0] if record_types else "A")
        elif propagation:
            result = check.propagation(tuple(record_types) if record_types else ("A",))
        else:
            result = check.run(tuple(record_types) if record_types else DEFAULT_TYPES, dnssec=not record_types)
    except (InvalidTargetError, InvalidRecordTypeError) as e:
        raise typer.BadParameter(str(e))  # Typer prints it as a usage error, exit code 2
    _report(ctx.obj, result, render_dns, verbose, findings, as_json)


@app.command()
def ptr(
    ctx: typer.Context,
    ip: str = typer.Argument(..., help="IPv4 or IPv6 address."),
    resolver: str | None = RESOLVER,
    verbose: int = VERBOSE,
    findings: bool = FINDINGS,
    as_json: bool = JSON,
):
    """Look up an IP's reverse DNS (PTR) name."""
    try:
        result = PtrCheck(ip, _nameserver(ctx.obj, resolver)).run()
    except InvalidTargetError as e:
        raise typer.BadParameter(str(e))
    _report(ctx.obj, result, render_ptr, verbose, findings, as_json)


@app.command()
def whois(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="Domain, URL or IP address."),
    verbose: int = VERBOSE,
    findings: bool = FINDINGS,
    as_json: bool = JSON,
):
    """Who registered a domain (RDAP, classic WHOIS fallback), or who owns an IP's network."""
    try:
        parsed = Target.parse(target)
    except InvalidTargetError as e:
        raise typer.BadParameter(str(e))
    if isinstance(parsed, IPTarget):
        result, render = IpWhoisCheck(parsed).run(), render_ip_whois
    else:
        result, render = DomainWhoisCheck(parsed, warn_days=ctx.obj.domain_expiry_warn_days).run(), render_domain_whois
    _report(ctx.obj, result, render, verbose, findings, as_json)


@app.command()
def ssl(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="Domain, URL or IP address."),
    port: int = typer.Option(443, "--port", "-p", min=1, max=65535, help="TCP port (e.g. 465, 993, 995)."),
    ip: str | None = PIN_IP,
    verbose: int = VERBOSE,
    findings: bool = FINDINGS,
    as_json: bool = JSON,
):
    """Check a server's TLS certificate: trust, expiry, names and chain."""
    try:
        check = SslCheck(target, port=port, ip=_pin_ip(ip), warn_days=ctx.obj.ssl_expiry_warn_days)
    except InvalidTargetError as e:
        raise typer.BadParameter(str(e))
    _report(ctx.obj, check.run(), render_ssl, verbose, findings, as_json)


@app.command()
def http(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="Domain, URL or IP address."),
    ip: str | None = PIN_IP,
    cloaking: bool = typer.Option(False, "--cloaking",
                                  help="Also fetch as Googlebot and as a Google-search visitor, and compare "
                                       "(finds SEO spam shown only to search engines)."),
    redirects: bool = typer.Option(False, "--redirects",
                                   help="Also follow http://, https://, http://www. and https://www. to where they "
                                        "end (missing https redirect, entries ending apart)."),
    cache_test: bool = typer.Option(False, "--cache-test",
                                    help="Request the final page 10 more times and count how many came from a cache."),
    headers_only: bool = typer.Option(False, "--headers",
                                      help="Only the status line and all headers of each response, like curl -sIL."),
    status_only: bool = typer.Option(False, "--status-code",
                                     help="Only the status code and URL of each response (every redirect)."),
    agent: str | None = typer.Option(None, "--user-agent", "-A",
                                     help="User-Agent for this run (overrides the user_agent setting), like curl -A."),
    timeout: float = typer.Option(TIMEOUT_SECONDS, "--timeout", min=0.1, help="Seconds to wait for each request."),
    verbose: int = VERBOSE,
    findings: bool = FINDINGS,
    as_json: bool = JSON,
):
    """Fetch https://<target>/ and show every redirect, its timing and the final headers."""
    if agent:
        set_user_agent(agent)  # --cloaking still sends its own visitor User-Agents
    set_timeout(timeout)
    if headers_only and status_only:
        raise typer.BadParameter("use either --headers or --status-code")
    if (headers_only or status_only) and (cloaking or cache_test or redirects):
        raise typer.BadParameter("--headers and --status-code show only that: not with --cloaking, "
                                 "--cache-test or --redirects")
    try:
        check = HttpCheck(target, ip=_pin_ip(ip), cloaking=cloaking, cache_test=cache_test, redirects=redirects,
                          page_checks=not (headers_only or status_only))
    except InvalidTargetError as e:
        raise typer.BadParameter(str(e))
    render = render_http_headers if headers_only else render_http_status if status_only else render_http
    _report(ctx.obj, check.run(), render, verbose, findings, as_json)


def _pin_ip(value: str | None):
    """--ip as an IP address object; anything else is a usage error (exit 2)."""
    try:
        return ip_address(value) if value is not None else None  # an empty --ip "" is an error too
    except ValueError as e:
        raise typer.BadParameter(str(e), param_hint="--ip")


@app.command()
def port(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="Domain, URL or IP address."),
    ports: list[int] | None = typer.Argument(None, min=1, max=65535, help="TCP ports to test, e.g. 22 3306."),
    port_list: str | None = typer.Option(None, "--ports", "-p",
                                         help="Ports as a list with ranges, e.g. 22,80,443,8000-8010."),
    presets: list[str] | None = typer.Option(
        None, "--preset", help=f"Port group (repeatable): {', '.join(PRESETS)}. Default: web, if no ports are given. "
                               "--preset mail alone tests the domain's mail server (SRV, else mail.<domain>), not the MX."),
    verbose: int = VERBOSE,
    findings: bool = FINDINGS,
    as_json: bool = JSON,
):
    """Test which TCP ports are open, closed or filtered, and show service banners."""
    try:
        listed = parse_ports(port_list) if port_list else ()
    except ValueError as e:
        raise typer.BadParameter(str(e), param_hint="--ports")
    explicit = (*(ports or []), *listed)
    mail_server = presets == ["mail"] and not explicit  # mail ports belong to the mail server, not the website
    if not explicit and not presets:
        presets = ["web"]
    unknown = [name for name in presets or [] if name not in PRESETS]
    if unknown:
        raise typer.BadParameter(f"unknown preset {unknown[0]!r}; choose from {', '.join(PRESETS)}",
                                 param_hint="--preset")
    all_ports = (*explicit, *(number for name in presets or [] for number in PRESETS[name]))
    try:
        check = PortCheck(target, all_ports, mail_server=mail_server)
    except InvalidTargetError as e:
        raise typer.BadParameter(str(e))
    _report(ctx.obj, check.run(), render_port, verbose, findings, as_json)


@app.command()
def recon(
    ctx: typer.Context,
    domain: str = typer.Argument(..., help="Domain or URL."),
    verbose: int = VERBOSE,
    findings: bool = FINDINGS,
    as_json: bool = JSON,
):
    """Quick full check: whois, dns, ssl and http in parallel, with root-cause findings."""
    try:
        check = ReconCheck(domain, ctx.obj)
    except InvalidTargetError as e:
        raise typer.BadParameter(str(e))
    result = check.run()
    _report(ctx.obj, result, render_recon, verbose, findings, as_json, all_findings=result.all_findings())


@app.command()
def deepscan(
    ctx: typer.Context,
    domain: str = typer.Argument(..., help="Domain or URL."),
    verbose: int = VERBOSE,
    findings: bool = FINDINGS,
    as_json: bool = JSON,
):
    """Slower full check: recon plus the DNSSEC chain and propagation (A, MX, SOA)."""
    try:
        check = DeepScanCheck(domain, ctx.obj)
    except InvalidTargetError as e:
        raise typer.BadParameter(str(e))
    _report(ctx.obj, check.run(), render_deepscan, verbose, findings, as_json)


@app.command()
def config(ctx: typer.Context):
    """Edit the settings in an arrow-key menu and save them to config.toml."""
    path = default_config_path()
    edited = ConfigWizard(ctx.obj).run()
    if edited is None:
        typer.echo("[*] Nothing saved.")
        return
    edited.save(path)
    typer.echo(f"[+] Saved :: {path}")


@app.command()
def update():
    """Install the newest Domain Scope release (for installs made with install.sh)."""
    checker = UpdateChecker()
    tag = checker.latest()
    if tag is None:
        typer.echo("[x] Couldn't find a release on GitHub (offline, or no release yet).", err=True)
        raise typer.Exit(1)
    if checker.newer() is None:
        typer.echo(f"[+] Up to date :: {version('domainscope')} (newest release: {tag})")
        return
    command = checker.install_command(tag)
    if command is None:
        typer.echo("[x] This copy wasn't installed with install.sh / uv: update it the way you installed it.", err=True)
        raise typer.Exit(1)
    if os.name == "nt":  # Windows can't replace the scope.exe that is running this command
        typer.echo("[*] Close this window's scope and run:\n    " + " ".join(f'"{part}"' for part in command))
        return
    typer.echo(f"[*] Installing {tag} ...")
    os.execv(command[0], command)  # becomes uv (this process ends), so nothing of the old version is running


@app.command()
def connect(
    target: str = typer.Argument(..., help="Host name or IP address."),
    port: int = typer.Argument(..., min=1, max=65535, help="TCP port, e.g. 25, 110, 143, 80."),
    tls: bool = typer.Option(False, "--tls", help="Start with TLS, like openssl s_client (465, 993, 995, 443)."),
    starttls: bool = typer.Option(False, "--starttls", help="SMTP: greeting, EHLO and STARTTLS, then TLS (25, 587)."),
    timeout: float = typer.Option(CONNECT_TIMEOUT_SECONDS, "--timeout", min=0.1,
                                  help="Seconds to try connecting. An open session closes after "
                                       f"{IDLE_SECONDS:g} s with no traffic."),
):
    """Open a TCP connection and type to it, like telnet (with --tls / --starttls: like openssl s_client)."""
    if tls and starttls:
        raise typer.BadParameter("use either --tls or --starttls")
    try:
        host = Target.parse(target).host
    except InvalidTargetError as e:
        raise typer.BadParameter(str(e))
    connection = Connection(host, port, tls=tls, starttls=starttls, timeout=timeout)
    try:
        notes = connection.open()
    except ConnectError as e:
        typer.echo(f"[x] {e}", err=True)
        raise typer.Exit(1)
    typer.echo(f"[+] Connected :: {host}:{port} ({connection.ip})")
    for note in notes:
        typer.echo(f"[*] {note}")
    if port in TLS_PORTS and not tls:
        typer.echo(f"[!] Port {port} usually starts with TLS: if nothing readable comes back, retry with --tls")
    typer.echo("[*] Type a line and press Enter to send it. Quit: Ctrl+D (Windows: Ctrl+Z, then Enter).")
    run_session(connection, sys.stdin, sys.stdout, on_close=lambda: os._exit(0))  # exit even mid-input


@app.command("open")
def open_site(  # not named open(), which would shadow Python's built-in
    domain: str = typer.Argument(..., help="Domain or URL to open (only the domain is used)."),
    ip: str = typer.Option(..., "--ip", help="Open the domain and its www twin from this IP."),
    plain_http: bool = typer.Option(False, "--http", help="Open http:// instead of https://."),
    port: int | None = typer.Option(None, "--port", "-p", min=1, max=65535,
                                    help="Port to connect to on that IP, e.g. an SSH tunnel (default 443, or 80 with --http)."),
):
    """Open a domain in a real browser from a given IP, like a hosts file entry for that one window."""
    address = _pin_ip(ip)
    try:
        target = Target.parse(domain)
    except InvalidTargetError as e:
        raise typer.BadParameter(str(e))
    if isinstance(target, IPTarget):
        raise typer.BadParameter("give a domain, not an IP address: the IP goes in --ip")
    try:
        browser = PinnedBrowser(target, address, scheme="http" if plain_http else "https", port=port)
        printer = Printer()
        printer.target(target.host)
        printer.note("Browser", browser.path)
        printer.note("Pinned IP", address)
        if port is not None:
            printer.note("Port", port)
        printer.note("Pinned names", ", ".join(browser.names))
        how_to_quit = "quit the browser with Cmd+Q (closing the window isn't enough)" if sys.platform == "darwin" \
            else "close the browser window"
        printer.note("To finish", f"{how_to_quit}, or press Ctrl+C here")
        browser.run()
    except BrowserError as e:
        typer.echo(f"[x] {e}", err=True)
        raise typer.Exit(1)
