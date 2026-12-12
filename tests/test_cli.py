import json
from unittest.mock import patch

import dns.resolver
import pytest
from typer.testing import CliRunner

from domainscope.cli import app
from tests.test_dns import fake_resolve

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
    result = runner.invoke(app, ["dns", "nope.example"])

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
    result = runner.invoke(app, ["ptr", "192.0.2.1"])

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
def test_config_can_hide_findings(mock_resolver, config_file):
    config_file.write_text("show_findings = false\n")
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    result = runner.invoke(app, ["dns", "nope.example"])

    assert result.exit_code == 1  # hidden findings still decide the exit code
    assert "DNS_NXDOMAIN" not in result.output


def test_bad_config_exits_2(config_file):
    config_file.write_text("colour = 'red'\n")
    result = runner.invoke(app, ["dns", "example.com"])

    assert result.exit_code == 2
    assert "Config error" in result.output


@patch("dns.resolver.Resolver")
def test_json_output_keeps_findings_and_exit_code(mock_resolver):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    result = runner.invoke(app, ["dns", "nope.example", "--json", "--no-findings"])

    assert result.exit_code == 1
    assert json.loads(result.output)["findings"][0]["code"] == "DNS_NXDOMAIN"
