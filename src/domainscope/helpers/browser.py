from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import time

from domainscope.exceptions import BrowserError
from domainscope.helpers.log import logged
from domainscope.helpers.target import DomainTarget

# Command names looked up on PATH, in order of preference.
PATH_NAMES = ("google-chrome", "google-chrome-stable", "chrome", "chromium", "chromium-browser",
              "microsoft-edge", "microsoft-edge-stable", "msedge", "brave-browser", "brave")
LINUX_PATHS = ("/opt/google/chrome/chrome", "/snap/bin/chromium", "/opt/microsoft/msedge/msedge",
               "/opt/brave.com/brave/brave", "/snap/bin/brave")
MAC_APPS = ("Google Chrome", "Chromium", "Microsoft Edge", "Brave Browser")
WINDOWS_PATHS = ("Google/Chrome/Application/chrome.exe", "Chromium/Application/chrome.exe",
                 "Microsoft/Edge/Application/msedge.exe", "BraveSoftware/Brave-Browser/Application/brave.exe")
WINDOWS_FOLDERS = ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")  # LOCALAPPDATA = per-user installs

STOP_SECONDS = 5      # after Ctrl+C: how long the browser gets to close before it is killed
CLEANUP_TRIES = 25    # the browser's helper processes can hold files for a moment after it exits
CLEANUP_PAUSE = 0.2


class PinnedBrowser:
    """One browser window where a domain (and its www twin) opens from a chosen IP.

    Chromium's --host-resolver-rules works like a hosts file entry for that one browser. It needs a
    separate profile: with the normal one, an already running browser opens the page and ignores the flag.
    """

    def __init__(self, target: DomainTarget, ip: IPv4Address | IPv6Address, scheme: str = "https",
                 port: int | None = None):
        self.path = find_browser()
        self.names = (target.name, target.twin)
        self._ip = ip
        self._scheme = scheme
        self._port = port  # None = the normal 443 / 80

    def run(self) -> None:
        """Open the browser, wait until it exits (or Ctrl+C) and delete its temporary profile."""
        profile = tempfile.mkdtemp(prefix="domainscope-", dir=self._profile_parent())
        try:
            self._launch_and_wait(profile)
        finally:
            _delete(profile)

    def arguments(self, profile: str) -> list[str]:
        address = f"[{self._ip}]" if self._ip.version == 6 else str(self._ip)
        if self._port is not None:
            address += f":{self._port}"  # only the connection changes: the page URL and Host header stay without a port
        rules = ",".join(f"MAP {name} {address}" for name in self.names)
        arguments = [str(self.path), f"--user-data-dir={profile}", f"--host-resolver-rules={rules}",
                     "--no-first-run", "--no-default-browser-check"]
        if self._scheme == "http":
            arguments.append("--disable-features=HttpsUpgrades")  # else Chrome silently tries https:// first
        return [*arguments, f"{self._scheme}://{self.names[0]}/"]

    def _launch_and_wait(self, profile: str) -> None:
        try:
            # The browser's own log lines are noise here, so they are dropped.
            process = subprocess.Popen(self.arguments(profile), stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as e:
            raise logged(BrowserError(f"Couldn't start {self.path}: {e.strerror or e}"), e) from e
        try:
            code = process.wait()
        except KeyboardInterrupt:  # a normal way to finish, not an error
            _stop(process)
            return
        if code != 0:
            raise logged(BrowserError(f"{self.path} stopped with exit code {code} (no graphical desktop, or it crashed)"))

    def _profile_parent(self) -> Path | None:
        """Where the profile goes: the system temp folder (None), except for snap browsers, which can't use it."""
        if not self.path.is_relative_to("/snap"):
            return None
        folder = Path.home() / "snap" / self.path.name / "common"
        folder.mkdir(parents=True, exist_ok=True)
        return folder


def find_browser() -> Path:
    """The first Chromium-based browser on PATH, else in the usual install locations of this OS."""
    for name in PATH_NAMES:
        found = shutil.which(name)
        if found:
            return Path(found)
    for path in _install_paths():
        if path.is_file():
            return path
    raise logged(BrowserError("No supported browser found: install Chrome, Chromium, Edge or Brave"))


def _install_paths() -> list[Path]:
    if sys.platform == "win32":
        folders = [Path(os.environ[name]) for name in WINDOWS_FOLDERS if os.environ.get(name)]
        return [folder / path for path in WINDOWS_PATHS for folder in folders]
    if sys.platform == "darwin":
        folders = [Path("/Applications"), Path.home() / "Applications"]
        return [folder / f"{app}.app" / "Contents" / "MacOS" / app for app in MAC_APPS for folder in folders]
    per_user = [Path.home() / ".local" / "bin" / name for name in PATH_NAMES]
    return [Path(path) for path in LINUX_PATHS] + per_user


def _stop(process: subprocess.Popen) -> None:
    """Ask the browser to close; kill it if it doesn't."""
    process.terminate()
    try:
        process.wait(STOP_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _delete(profile: str) -> None:
    """Delete the profile, retrying while files are still locked (Windows) or being written."""
    for _ in range(CLEANUP_TRIES):
        shutil.rmtree(profile, ignore_errors=True)
        if not os.path.exists(profile):
            return
        time.sleep(CLEANUP_PAUSE)
    raise logged(BrowserError(f"Couldn't delete the temporary browser profile, delete it by hand: {profile}"))
