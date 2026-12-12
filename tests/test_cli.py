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
