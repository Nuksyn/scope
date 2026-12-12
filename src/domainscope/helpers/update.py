"""Is there a newer Domain Scope release? Releases are the repo's tags named vX.Y.Z (e.g. v0.3.0)."""
from importlib.metadata import version
import logging
from pathlib import Path
import re
import shutil
import sys
import time

import httpx
import platformdirs

from domainscope.helpers.http import make_client

# shortcut: one page of 100 tags is read, enough for years of releases; paginate if it ever isn't.
TAGS_URL = "https://api.github.com/repos/Nuksyn/scope/tags?per_page=100"
ARCHIVE_URL = "https://github.com/Nuksyn/scope/archive/{tag}.tar.gz"
RELEASE_TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)")  # only exact release tags, e.g. not v0.2.0-legacy
CHECK_EVERY_SECONDS = 24 * 60 * 60
TIMEOUT_SECONDS = 2.0  # the startup check must never make a command noticeably slower

logger = logging.getLogger(__name__)


def default_stamp_path() -> Path:
    """An empty file whose modification time is the last update check (per-OS user cache folder)."""
    return platformdirs.user_cache_path("domainscope", appauthor=False) / "last-update-check"


def installed_version() -> tuple[int, int, int]:
    """The running version as numbers: "0.3.0.dev0" -> (0, 3, 0)."""
    major, minor, patch = re.match(r"(\d+)\.(\d+)\.(\d+)", version("domainscope")).groups()
    return int(major), int(minor), int(patch)


def tag_version(tag: str) -> tuple[int, int, int]:
    """ "v0.4.1" -> (0, 4, 1); only call it on tags that match RELEASE_TAG."""
    return tuple(int(part) for part in RELEASE_TAG.fullmatch(tag).groups())


class UpdateChecker:
    """Finds the newest release on GitHub and builds the uv command that installs it."""

    def __init__(self, http: httpx.Client | None = None):
        self._http = http

    def latest(self) -> str | None:
        """The newest release tag (e.g. "v0.4.0"), or None when there is none or GitHub can't be reached."""
        client = self._http or make_client()
        try:
            response = client.get(TAGS_URL, timeout=TIMEOUT_SECONDS)
            response.raise_for_status()
            names = [tag["name"] for tag in response.json()]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:  # offline, rate limit, odd JSON
            logger.warning("update check failed: %s", e)
            return None
        releases = [name for name in names if isinstance(name, str) and RELEASE_TAG.fullmatch(name)]
        return max(releases, key=tag_version, default=None)

    def newer(self) -> str | None:
        """The newest release tag if it's newer than the running version, else None."""
        tag = self.latest()
        return tag if tag and tag_version(tag) > installed_version() else None

    @staticmethod
    def due(stamp: Path) -> bool:
        """True at most once a day: the first call after CHECK_EVERY_SECONDS also resets the clock."""
        if stamp.exists() and time.time() - stamp.stat().st_mtime < CHECK_EVERY_SECONDS:
            return False
        stamp.parent.mkdir(parents=True, exist_ok=True)
        stamp.touch()
        return True

    @staticmethod
    def install_command(tag: str) -> list[str] | None:
        """The uv command that installs `tag`; None when this copy wasn't installed by `uv tool`
        (e.g. a development venv), since uv would then install a second, separate copy."""
        if not (Path(sys.prefix) / "uv-receipt.toml").exists():  # uv writes it into every tool it installs
            return None
        uv = shutil.which("uv") or shutil.which("uv", path=str(Path.home() / ".local" / "bin"))
        if uv is None:
            return None
        return [uv, "tool", "install", "--reinstall", "--force",
                f"domainscope @ {ARCHIVE_URL.format(tag=tag)}"]
