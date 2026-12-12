from unittest.mock import patch

import dns.resolver
from typer.testing import CliRunner

from domainscope.cli import app
from domainscope.helpers.log import size_warning, WARN_SIZE_MB

runner = CliRunner()
MB = 1024 * 1024


def test_no_warning_when_log_missing(tmp_path):
    assert size_warning(tmp_path / "errors.log") is None


def test_no_warning_below_threshold(tmp_path):
    path = tmp_path / "errors.log"
    path.write_bytes(b"x" * 10)
    assert size_warning(path) is None


def test_warning_at_threshold(tmp_path):
    path = tmp_path / "errors.log"
    with open(path, "wb") as f:
        f.truncate(WARN_SIZE_MB * MB)  # a sparse file: the right size without writing 200 MB
    assert size_warning(path) == f"[!] Error log is {WARN_SIZE_MB} MB: {path}"


@patch("dns.resolver.Resolver")
def test_failed_lookup_is_logged_with_name_and_traceback(mock_resolver, log_file):
    mock_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
    runner.invoke(app, ["dns", "nope.example", "-t", "A"])

    text = log_file.read_text(encoding="utf-8")
    assert "nope.example A lookup failed" in text
    assert "Traceback" in text
    assert "dns.resolver.NXDOMAIN" in text  # the original dnspython error is kept


@patch("domainscope.cli.size_warning", return_value="[!] Error log is 250 MB: x")
@patch("dns.resolver.Resolver")
def test_size_warning_printed_at_startup(mock_resolver, mock_warning):
    result = runner.invoke(app, ["dns", "192.0.2.1"])
    assert "[!] Error log is 250 MB" in result.stderr
