from dataclasses import dataclass, fields
from pathlib import Path
import json
import tomllib

import platformdirs

from domainscope.exceptions import ConfigError


def default_config_path() -> Path:
    """config.toml in the per-OS user config folder (e.g. ~/.config/domainscope/ on Linux)."""
    return platformdirs.user_config_path("domainscope", appauthor=False) / "config.toml"


@dataclass(frozen=True)
class Config:
    """User settings. Every field's default is used when the file (or the setting) is missing."""
    show_findings: bool = True
    domain_expiry_warn_days: int = 30  # whois warns when the domain expires sooner than this
    ssl_expiry_warn_days: int = 14     # ssl warns when the certificate expires sooner than this
    user_agent: str = ""               # HTTP User-Agent; empty = DomainScope/<version>
    resolver: str = ""                 # dns/ptr/email resolver: an IP or google/cloudflare/quad9/opendns; empty = own
    check_updates: bool = True         # once a day, say when a newer release is out (`scope update` installs it)

    @classmethod
    def load(cls, path: Path) -> "Config":
        if not path.exists():
            return cls()
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, OSError, UnicodeDecodeError) as e:
            raise ConfigError(f"{path}: {e}") from e

        known = {f.name: f for f in fields(cls)}
        unknown = sorted(data.keys() - known.keys())
        if unknown:
            raise ConfigError(f"{path}: unknown setting(s): {', '.join(unknown)}")
        for name, value in data.items():
            expected = type(known[name].default)  # the default's type is the setting's type
            if type(value) is not expected:       # `is`, so 1 doesn't pass as a bool
                raise ConfigError(f"{path}: {name} must be {expected.__name__}, got {value!r}")
        return cls(**data)

    def save(self, path: Path) -> None:
        """Write every setting to `path` as TOML (comments in an existing file are not kept)."""
        lines = [f"{f.name} = {_toml_value(getattr(self, f.name))}" for f in fields(self)]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _toml_value(value) -> str:
    """One flat setting as TOML. Strings: JSON's quoting and escapes are valid TOML basic strings."""
    if isinstance(value, bool):  # before int: bool is a subclass of int
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return json.dumps(value)
