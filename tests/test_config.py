import re

import pytest

from domainscope.exceptions import ConfigError
from domainscope.helpers.config import Config


def test_missing_file_gives_defaults(tmp_path):
    assert Config.load(tmp_path / "config.toml") == Config()


def test_setting_is_read(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text("show_findings = false\n")
    assert Config.load(path).show_findings is False


@pytest.mark.parametrize("text, message", [
    ("show_findings = ", "config.toml: "),                # broken TOML
    ("colour = 'red'\n", "unknown setting(s): colour"),
    ("show_findings = 1\n", "must be bool"),
])
def test_bad_file_raises(tmp_path, text, message):
    path = tmp_path / "config.toml"
    path.write_text(text)
    with pytest.raises(ConfigError, match=re.escape(message)):
        Config.load(path)
