import json
import os
from unittest.mock import patch

import dns.resolver
import httpx
import pytest
from typer.testing import CliRunner

from domainscope.checks.dns import DnsResult
from domainscope.checks.recon import ReconResult
from domainscope.checks.ssl import Handshake
from domainscope.cli import app
from domainscope.exceptions import BrowserError
from domainscope.helpers.config import Config
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.http import make_client
from domainscope.checks.port import PortResult, PRESETS
from domainscope.helpers.target import DomainTarget, Target
from tests.cert_fakes import make_cert
from tests.rdap_fakes import transport
from tests.test_cloaking import cloaking_site
from tests.test_port import ADDRESSES, fake_socket
from tests.test_deepscan import deep_result
from tests.test_dns import fake_resolve
from tests.test_recon import TARGET, results

runner = CliRunner()


@patch("dns.resolver.Resolver")
def test_dns_prints_target_and_records(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    result = runner.invoke(app, ["dns", "https://Example.com/", "-t", "mx"])

    assert result.exit_code == 0
    assert "[*] Target :: example.com" in result.output
    assert "MX :: 10 mail.example.com." in result.output


@patch("dns.resolver.Resolver")
def test_dns_nxdomain_exits_1(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    result = runner.invoke(app, ["dns", "nope.example", "--findings"])

    assert result.exit_code == 1
    assert "DNS_NXDOMAIN" in result.output


@pytest.mark.parametrize("args", [
    ["dns", "192.0.2.1"],              # an IP, not a domain
    ["dns", "1.1.1.0/24"],             # a CIDR range
    ["dns", "example.com", "-t", "AAAAA"],  # unknown record type
])
@patch("dns.resolver.Resolver")
def test_dns_bad_input_exits_2(mock_resolver, args):
    result = runner.invoke(app, args)

    assert result.exit_code == 2
    mock_resolver.return_value.resolve.assert_not_called()


@patch("dns.resolver.Resolver")
def test_ptr_missing_is_info_so_exit_0(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    result = runner.invoke(app, ["ptr", "192.0.2.1", "--findings"])

    assert result.exit_code == 0
    assert "[*] Target :: 192.0.2.1" in result.output
    assert "PTR_MISSING" in result.output


@patch("dns.resolver.Resolver")
def test_ptr_timeout_exits_1(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.LifetimeTimeout(timeout=5.0, errors={})
    assert runner.invoke(app, ["ptr", "192.0.2.1"]).exit_code == 1


@pytest.mark.parametrize("bad_input", ["example.com", "1.1.1.0/24", "user@example.com"])
@patch("dns.resolver.Resolver")
def test_ptr_bad_input_exits_2(mock_resolver, bad_input):
    assert runner.invoke(app, ["ptr", bad_input]).exit_code == 2
    mock_resolver.return_value.resolve.assert_not_called()


@patch("dns.resolver.Resolver")
def test_findings_hidden_by_default(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    result = runner.invoke(app, ["dns", "nope.example"])

    assert result.exit_code == 1  # hidden findings still decide the exit code
    assert "DNS_NXDOMAIN" not in result.output
    assert "[!] Findings :: 1 problem(s) found: add --findings to see them" in result.output


@patch("dns.resolver.Resolver")
def test_findings_flag_or_setting_shows_them(mock_resolver, config_file):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    assert "DNS_NXDOMAIN" in runner.invoke(app, ["dns", "nope.example", "--findings"]).output
    config_file.write_text("show_findings = true\n")
    assert "DNS_NXDOMAIN" in runner.invoke(app, ["dns", "nope.example"]).output


def test_bad_config_exits_2(config_file):
    config_file.write_text("colour = 'red'\n")
    result = runner.invoke(app, ["dns", "example.com"])

    assert result.exit_code == 2
    assert "Config error" in result.output


@patch("dns.resolver.Resolver")
def test_json_output_keeps_findings_and_exit_code(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    result = runner.invoke(app, ["dns", "nope.example", "--json"])

    assert result.exit_code == 1
    assert json.loads(result.output)["findings"][0]["code"] == "DNS_NXDOMAIN"


@patch("domainscope.checks.whois.make_client", return_value=make_client(transport()))
def test_whois_domain(mock_client):
    result = runner.invoke(app, ["whois", "https://www.example.com/path"])

    assert result.exit_code == 0
    assert "Registrar  :: Example Registrar" in result.output


@patch("dns.resolver.Resolver")
@patch("domainscope.checks.whois.make_client", return_value=make_client(transport()))
def test_whois_ip_json(mock_client, mock_resolver):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    result = runner.invoke(app, ["whois", "192.0.2.1", "--json"])

    assert result.exit_code == 0
    assert json.loads(result.output)["organisation"] == "Example Org"


@patch("domainscope.checks.whois.make_client", return_value=make_client(transport()))
def test_whois_warn_days_from_config(mock_client, config_file):
    config_file.write_text("domain_expiry_warn_days = 100000\n")  # example.com expires in 2030
    result = runner.invoke(app, ["whois", "example.com", "--findings"])

    assert result.exit_code == 1
    assert "DOMAIN_EXPIRING" in result.output


def test_whois_bad_input_exits_2():
    assert runner.invoke(app, ["whois", "1.1.1.0/24"]).exit_code == 2


@patch("domainscope.checks.ssl.SslCheck._connect")
def test_ssl_expiring_uses_config_threshold(mock_connect, config_file):
    config_file.write_text("ssl_expiry_warn_days = 1000\n")
    mock_connect.return_value = Handshake("192.0.2.10", "TLSv1.3", "TLS_AES_256_GCM_SHA384", (make_cert(),))
    result = runner.invoke(app, ["ssl", "example.com", "--ip", "192.0.2.10", "-p", "8443", "--findings"])

    assert result.exit_code == 1
    assert "SSL_EXPIRING" in result.output
    assert "192.0.2.10 port 8443 (pinned with --ip)" in result.output


@pytest.mark.parametrize("args", [["ssl", "example.com", "--ip", "nope"], ["ssl", "example.com", "-p", "0"],
                                  ["ssl", "1.1.1.0/24"]])
def test_ssl_bad_input_exits_2(args):
    assert runner.invoke(app, args).exit_code == 2


@patch("domainscope.checks.http.make_client")
def test_http_command(mock_client):
    mock_client.return_value = make_client(httpx.MockTransport(lambda request: httpx.Response(503)))
    result = runner.invoke(app, ["http", "example.com", "--json"])

    assert result.exit_code == 1
    data = json.loads(result.output)
    assert data["hops"][0]["status"] == 503
    assert data["findings"][0]["code"] == "HTTP_SERVER_ERROR"


@pytest.mark.parametrize("args", [["http", "example.com", "--ip", "nope"], ["http", "1.1.1.0/24"]])
def test_http_bad_input_exits_2(args):
    assert runner.invoke(app, args).exit_code == 2


@patch("socket.getaddrinfo", return_value=ADDRESSES)
@patch("socket.create_connection", return_value=fake_socket())
def test_port_defaults_to_web_preset(mock_connect, mock_getaddrinfo):
    result = runner.invoke(app, ["port", "example.com"])

    assert result.exit_code == 0  # open/closed/filtered ports are data, not problems
    # connections run in parallel threads, so only the set of ports is fixed (result order is tested in test_port)
    assert sorted(call.args[0][1] for call in mock_connect.call_args_list) == [80, 443, 8080, 8443]
    assert "[+] 443 (https)" in result.output


@patch("socket.getaddrinfo", return_value=ADDRESSES)
@patch("socket.create_connection", side_effect=ConnectionRefusedError())
def test_port_ports_then_presets_json(mock_connect, mock_getaddrinfo):
    result = runner.invoke(app, ["port", "example.com", "2222", "--preset", "ssh-ftp", "--json"])

    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["ip"] == "192.0.2.10"
    assert [(p["port"], p["state"]) for p in data["ports"]] == [(2222, "CLOSED"), (22, "CLOSED"), (21, "CLOSED"), (990, "CLOSED")]


@patch("socket.getaddrinfo", side_effect=OSError("no such host"))
def test_port_lookup_failure_exits_1(mock_getaddrinfo):
    result = runner.invoke(app, ["port", "nope.example", "--findings"])

    assert result.exit_code == 1
    assert "PORT_LOOKUP_FAILED" in result.output


@pytest.mark.parametrize("args", [["port", "example.com", "--preset", "nope"], ["port", "example.com", "0"],
                                  ["port", "example.com", "65536"], ["port", "1.1.1.0/24"]])
@patch("socket.create_connection")
def test_port_bad_input_exits_2(mock_connect, args):
    assert runner.invoke(app, args).exit_code == 2
    mock_connect.assert_not_called()


@patch("domainscope.checks.http.make_client")
def test_http_cloaking_flag(mock_client):
    mock_client.return_value = make_client(httpx.MockTransport(cloaking_site))
    result = runner.invoke(app, ["http", "example.com", "--cloaking", "--findings"])

    assert result.exit_code == 1
    assert "HTTP_CLOAKING" in result.output and "Search Engine View" in result.output


@patch("domainscope.cli.ReconCheck.run")
def test_recon_exit_code_counts_every_check(mock_run):
    whois, dns, ssl, http = results()
    http.findings.append(Finding(Severity.WARNING, "HTTP_CLIENT_ERROR", "404"))  # only the http part has a problem
    mock_run.return_value = ReconResult(TARGET, whois, dns, ssl, http)
    result = runner.invoke(app, ["recon", "example.com", "--json"])

    assert result.exit_code == 1
    assert json.loads(result.output)["http"]["findings"][0]["code"] == "HTTP_CLIENT_ERROR"


def test_recon_rejects_ip():
    assert runner.invoke(app, ["recon", "192.0.2.1"]).exit_code == 2


def test_user_agent_from_config(config_file):
    config_file.write_text('user_agent = "Mozilla/5.0 (test)"')
    seen = []
    fake_network = httpx.MockTransport(lambda request: seen.append(request) or httpx.Response(200))
    with patch("domainscope.checks.http.make_client", lambda: make_client(fake_network)):
        runner.invoke(app, ["http", "example.com"])
    assert seen[0].headers["User-Agent"] == "Mozilla/5.0 (test)"


def test_user_agent_option_beats_config(config_file):
    config_file.write_text('user_agent = "from config"')
    seen = []
    fake_network = httpx.MockTransport(lambda request: seen.append(request) or httpx.Response(200))
    with patch("domainscope.checks.http.make_client", lambda: make_client(fake_network)):
        runner.invoke(app, ["http", "example.com", "-A", "curl/8.0"])
    assert seen[0].headers["User-Agent"] == "curl/8.0"


def test_dns_trace_uses_first_type():
    with patch("domainscope.cli.DnsCheck.trace") as mock_trace:
        mock_trace.return_value = DnsResult(TARGET)
        runner.invoke(app, ["dns", "example.com", "--trace", "-t", "MX", "-t", "TXT"])
    mock_trace.assert_called_once_with("MX")


def test_dns_modes_exclude_each_other():
    assert runner.invoke(app, ["dns", "example.com", "--trace", "--propagation"]).exit_code == 2
    assert runner.invoke(app, ["dns", "example.com", "--dnssec", "--trace"]).exit_code == 2


@patch("domainscope.cli.DeepScanCheck.run")
def test_deepscan_exit_code_counts_every_part(mock_run):
    mock_run.return_value = deep_result()
    result = runner.invoke(app, ["deepscan", "example.com", "--json"])
    assert result.exit_code == 1  # RECON_ROOT is critical
    data = json.loads(result.output)
    assert set(data) >= {"recon", "dnssec", "propagation", "findings"}
    assert "DNS_RESOLVERS_DISAGREE" in [finding["code"] for finding in data["findings"]]


@patch("domainscope.cli.ConfigWizard")
def test_config_saves_the_edited_settings(wizard, config_file):
    wizard.return_value.run.return_value = Config(ssl_expiry_warn_days=7)
    result = runner.invoke(app, ["config"])
    assert result.exit_code == 0
    assert Config.load(config_file) == Config(ssl_expiry_warn_days=7)


@patch("domainscope.cli.ConfigWizard")
def test_config_quit_writes_nothing(wizard, config_file):
    wizard.return_value.run.return_value = None
    assert "Nothing saved" in runner.invoke(app, ["config"]).output
    assert not config_file.exists()


@patch("dns.resolver.Resolver")
def test_dns_resolver_flag_asks_that_server(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    result = runner.invoke(app, ["dns", "example.com", "-t", "A", "--resolver", "cloudflare"])
    assert result.exit_code == 0
    mock_resolver.assert_called_once_with(configure=False)  # not the machine's own resolvers
    assert mock_resolver.return_value.nameservers == ["1.1.1.1"]
    assert "[*] Resolver :: 1.1.1.1" in result.output


@patch("dns.resolver.Resolver")
def test_resolver_setting_and_flag_override(mock_resolver, config_file):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    config_file.write_text('resolver = "9.9.9.9"\n')
    runner.invoke(app, ["ptr", "1.2.3.4"])
    assert mock_resolver.return_value.nameservers == ["9.9.9.9"]
    runner.invoke(app, ["ptr", "1.2.3.4", "--resolver", "local"])  # the flag wins: back to the machine's own
    mock_resolver.assert_called_with(configure=True)


@pytest.mark.parametrize("args", [
    ["dns", "example.com", "--resolver", "nope"],
    ["ptr", "1.2.3.4", "--resolver", "8.8.8"],
    ["dns", "example.com", "--trace", "--resolver", "8.8.8.8"],
])
def test_bad_resolver_use_exits_2(args):
    assert runner.invoke(app, args).exit_code == 2


@patch("domainscope.cli.UpdateChecker.newer", return_value="v9.0.0")
@patch("dns.resolver.Resolver")
def test_startup_notice_once_a_day_on_stderr(mock_resolver, _newer):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    first = runner.invoke(app, ["dns", "example.com", "-t", "A", "--json"])
    assert "[!] Domain Scope v9.0.0 is available: run scope update" in first.stderr
    json.loads(first.stdout)  # the notice never mixes into --json output
    assert "available" not in runner.invoke(app, ["dns", "example.com", "-t", "A"]).stderr  # same day


@patch("domainscope.cli.UpdateChecker.newer", return_value="v9.0.0")
@patch("dns.resolver.Resolver")
def test_check_updates_setting_turns_the_notice_off(mock_resolver, _newer, config_file):
    mock_resolver.return_value.resolve.side_effect = fake_resolve
    config_file.write_text("check_updates = false\n")
    assert "available" not in runner.invoke(app, ["dns", "example.com", "-t", "A"]).stderr


@patch("domainscope.cli.UpdateChecker.latest", return_value="v0.0.1")
def test_update_when_up_to_date(_latest):
    result = runner.invoke(app, ["update"])
    assert result.exit_code == 0 and "[+] Up to date" in result.stdout


@patch("domainscope.cli.os.execv")
@patch("domainscope.cli.UpdateChecker.install_command", return_value=["/bin/uv", "tool", "install", "x"])
@patch("domainscope.cli.UpdateChecker.latest", return_value="v9.0.0")
def test_update_hands_over_to_uv(_latest, _command, execv):
    runner.invoke(app, ["update"])
    if os.name != "nt":
        execv.assert_called_once_with("/bin/uv", ["/bin/uv", "tool", "install", "x"])


@patch("domainscope.cli.UpdateChecker.install_command", return_value=None)
@patch("domainscope.cli.UpdateChecker.latest", return_value="v9.0.0")
def test_update_refuses_a_copy_not_installed_by_uv(_latest, _command):
    result = runner.invoke(app, ["update"])
    assert result.exit_code == 1 and "wasn't installed with install.sh" in result.stderr


@patch("domainscope.cli.UpdateChecker.latest", return_value=None)
def test_update_offline(_latest):
    assert runner.invoke(app, ["update"]).exit_code == 1


@pytest.mark.parametrize("args, mail_server, ports", [
    (["port", "example.com", "--ports", "22,8000-8001"], False, (22, 8000, 8001)),
    (["port", "example.com", "25", "-p", "80"], False, (25, 80)),
    (["port", "example.com", "--preset", "mail"], True, PRESETS["mail"]),
    (["port", "example.com", "--preset", "mail", "--preset", "web"], False, PRESETS["mail"] + PRESETS["web"]),
])
def test_port_lists_and_mail_server(args, mail_server, ports):
    with patch("domainscope.cli.PortCheck") as check:
        check.return_value.run.return_value = PortResult(Target.parse("example.com"))
        runner.invoke(app, args)
    assert check.call_args.args[1] == ports
    assert check.call_args.kwargs["mail_server"] is mail_server


def test_port_bad_list_exits_2():
    assert runner.invoke(app, ["port", "example.com", "--ports", "80-"]).exit_code == 2


def test_connect_tls_and_starttls_exclude_each_other():
    assert runner.invoke(app, ["connect", "example.com", "25", "--tls", "--starttls"]).exit_code == 2


@patch("domainscope.cli.Connection")
def test_connect_failure_exits_1(connection):
    from domainscope.exceptions import ConnectError
    connection.return_value.open.side_effect = ConnectError("example.com:25: Connection refused")
    result = runner.invoke(app, ["connect", "https://example.com/", "25"])
    assert result.exit_code == 1 and "[x] example.com:25: Connection refused" in result.stderr
    assert connection.call_args.args[:2] == ("example.com", 25)  # a URL is reduced to its host


@pytest.mark.parametrize("args", [
    ["-t", "ns, a", "-t", "MX"],   # comma list + repeated option
    ["-t", "ns", "a", "mx"],       # words after -t
    ["-t", "ns,a", "NS", "mx", "A"],  # repeats dropped, first order kept
])
@patch("domainscope.cli.DnsCheck")
def test_dns_types(check, args):
    runner.invoke(app, ["dns", "example.com", *args])
    assert check.return_value.run.call_args.args == (("NS", "A", "MX"),)
    assert check.return_value.run.call_args.kwargs == {"dnssec": False}  # chosen types: no DNSSEC


@patch("domainscope.cli.DnsCheck")
def test_dns_default_includes_dnssec(check):
    runner.invoke(app, ["dns", "example.com"])
    assert check.return_value.run.call_args.kwargs == {"dnssec": True}


def test_http_headers_skips_page_checks_and_extras():
    with patch("domainscope.cli.HttpCheck") as check:
        runner.invoke(app, ["http", "example.com", "--headers"])
    assert check.call_args.kwargs["page_checks"] is False
    assert runner.invoke(app, ["http", "example.com", "--headers", "--redirects"]).exit_code == 2


def test_plain_scope_shows_logo_and_help():
    result = runner.invoke(app, [])
    assert result.exit_code == 0
    assert "reconnaissance tool" in result.output and "|_____/" in result.output and "dns" in result.output


@pytest.mark.parametrize("platform, hint", [("linux", "close the browser window"), ("darwin", "Cmd+Q")])
@patch("domainscope.helpers.browser.find_browser", return_value="/usr/bin/google-chrome")
@patch("domainscope.cli.PinnedBrowser.run")
def test_open_shows_what_is_pinned(mock_run, mock_find, platform, hint):
    with patch("domainscope.cli.sys.platform", platform):
        result = runner.invoke(app, ["open", "https://Example.com/shop", "--ip", "192.0.2.10"])

    assert result.exit_code == 0
    mock_run.assert_called_once_with()
    for text in ("Target :: example.com", "Pinned IP :: 192.0.2.10", "example.com, www.example.com", hint):
        assert text in result.output


@pytest.mark.parametrize("flags, scheme, port", [([], "https", None), (["--http"], "http", None),
                                                 (["--http", "--port", "9002"], "http", 9002)])
@patch("domainscope.cli.PinnedBrowser")
def test_open_scheme_and_port(mock_browser, flags, scheme, port):
    runner.invoke(app, ["open", "example.com", "--ip", "192.0.2.10", *flags])
    assert mock_browser.call_args.kwargs == {"scheme": scheme, "port": port}


@pytest.mark.parametrize("args", [["example.com"], ["example.com", "--ip", "nope"], ["example.com", "--ip", ""],
                                  ["192.0.2.1", "--ip", "192.0.2.10"], ["a@example.com", "--ip", "192.0.2.10"],
                                  ["example.com", "--ip", "192.0.2.10", "--port", "70000"]])
@patch("domainscope.cli.PinnedBrowser")
def test_open_bad_input_exits_2(mock_browser, args):
    assert runner.invoke(app, ["open", *args]).exit_code == 2
    mock_browser.assert_not_called()


@patch("domainscope.cli.PinnedBrowser", side_effect=BrowserError("No supported browser found"))
def test_open_without_a_browser_exits_1(mock_browser):
    result = runner.invoke(app, ["open", "example.com", "--ip", "192.0.2.10"])
    assert result.exit_code == 1
    assert "[x] No supported browser found" in result.output
