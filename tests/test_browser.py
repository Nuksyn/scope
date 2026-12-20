"""PinnedBrowser with a fake process: no test ever launches a real browser."""
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import patch
import shutil
import subprocess

import pytest

from domainscope.exceptions import BrowserError
from domainscope.helpers.browser import PinnedBrowser, find_browser
from domainscope.helpers.target import DomainTarget

CHROME = "/usr/bin/google-chrome"


class FakeBrowser:
    """Stands in for subprocess.Popen: writes into the profile, then "exits" as told."""

    def __init__(self, *waits):
        self.waits = list(waits)  # what each wait() does: return a code, or raise
        self.calls = []

    def __call__(self, arguments, **options):
        assert not options.get("shell")
        self.profile = Path(arguments[1].removeprefix("--user-data-dir="))
        (self.profile / "Cookies").write_text("data")
        return self

    def wait(self, timeout=None):
        result = self.waits.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result

    def terminate(self):
        self.calls.append("terminate")

    def kill(self):
        self.calls.append("kill")


@pytest.fixture(autouse=True)
def temp_folder(tmp_path):
    """Profiles are created here, so a test can see whether anything was left behind."""
    folder = tmp_path / "temp"
    folder.mkdir()
    with patch("tempfile.gettempdir", return_value=str(folder)), patch("domainscope.helpers.browser.CLEANUP_PAUSE", 0):
        yield folder


def pinned(domain="example.com", ip="192.0.2.10", scheme="https", path=CHROME, port=None):
    with patch("shutil.which", return_value=path):
        return PinnedBrowser(DomainTarget(domain), ip_address(ip), scheme, port)


# --- finding the browser

@patch("shutil.which", side_effect=lambda name: "/usr/bin/brave" if name == "brave" else None)
def test_browser_on_path_is_used(mock_which):
    assert find_browser() == Path("/usr/bin/brave")


@pytest.mark.parametrize("platform, installed", [
    ("linux", "/opt/google/chrome/chrome"),
    ("linux", "/snap/bin/chromium"),
    ("linux", "/home/me/.local/bin/chromium"),
    ("darwin", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
    ("darwin", "/home/me/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
    ("win32", "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"),
    ("win32", "C:/Users/me/AppData/Local/Google/Chrome/Application/chrome.exe"),
])
@patch.dict("os.environ", {"PROGRAMFILES": "C:/Program Files", "PROGRAMFILES(X86)": "C:/Program Files (x86)",
                           "LOCALAPPDATA": "C:/Users/me/AppData/Local"})
@patch("pathlib.Path.home", return_value=Path("/home/me"))
@patch("shutil.which", return_value=None)
def test_install_locations_of_each_os(mock_which, mock_home, platform, installed):
    with patch("sys.platform", platform), \
            patch("pathlib.Path.is_file", autospec=True, side_effect=lambda path: path.as_posix() == installed):
        assert find_browser().as_posix() == installed


@pytest.mark.parametrize("platform", ["linux", "darwin", "win32"])
@patch("pathlib.Path.is_file", return_value=False)
@patch("shutil.which", return_value=None)
def test_no_browser_found(mock_which, mock_is_file, platform):
    with patch("sys.platform", platform), pytest.raises(BrowserError, match="No supported browser"):
        find_browser()


# --- arguments

@pytest.mark.parametrize("domain, ip, rule", [
    ("example.com", "192.0.2.10", "MAP example.com 192.0.2.10,MAP www.example.com 192.0.2.10"),
    ("www.example.com", "192.0.2.10", "MAP www.example.com 192.0.2.10,MAP example.com 192.0.2.10"),
    ("example.com", "2001:db8::1", "MAP example.com [2001:db8::1],MAP www.example.com [2001:db8::1]"),
])
def test_map_rule(domain, ip, rule):
    assert f"--host-resolver-rules={rule}" in pinned(domain, ip).arguments("/tmp/profile")


@pytest.mark.parametrize("ip, rule", [
    ("127.0.0.1", "MAP example.com 127.0.0.1:9002,MAP www.example.com 127.0.0.1:9002"),
    ("::1", "MAP example.com [::1]:9002,MAP www.example.com [::1]:9002"),
])
def test_port_goes_in_the_rule_not_in_the_url(ip, rule):
    arguments = pinned(ip=ip, port=9002).arguments("/tmp/profile")
    assert f"--host-resolver-rules={rule}" in arguments
    assert arguments[-1] == "https://example.com/"


def test_https_arguments():
    arguments = pinned().arguments("/tmp/profile")
    assert arguments[0] == str(Path(CHROME))
    assert arguments[-1] == "https://example.com/"
    assert {"--user-data-dir=/tmp/profile", "--no-first-run", "--no-default-browser-check"} <= set(arguments)
    assert not any("certificate" in argument or "HttpsUpgrades" in argument for argument in arguments)


def test_http_stays_http():
    arguments = pinned(scheme="http").arguments("/tmp/profile")
    assert arguments[-1] == "http://example.com/"
    assert "--disable-features=HttpsUpgrades" in arguments


# --- running and cleaning up

def test_profile_deleted_after_normal_exit(temp_folder):
    fake = FakeBrowser(0)
    with patch("subprocess.Popen", fake):
        pinned().run()
    assert fake.profile.parent == temp_folder
    assert list(temp_folder.iterdir()) == []


@patch("subprocess.Popen", side_effect=PermissionError(13, "Permission denied"))
def test_profile_deleted_when_launch_fails(mock_popen, temp_folder):
    with pytest.raises(BrowserError, match="Permission denied"):
        pinned().run()
    assert list(temp_folder.iterdir()) == []


def test_browser_that_fails_to_start_is_an_error(temp_folder):
    with patch("subprocess.Popen", FakeBrowser(1)), pytest.raises(BrowserError, match="exit code 1"):
        pinned().run()
    assert list(temp_folder.iterdir()) == []


@pytest.mark.parametrize("waits, calls", [
    ([KeyboardInterrupt(), 0], ["terminate"]),
    ([KeyboardInterrupt(), subprocess.TimeoutExpired("chrome", 5), -9], ["terminate", "kill"]),
])
def test_ctrl_c_stops_the_browser_and_deletes_the_profile(temp_folder, waits, calls):
    fake = FakeBrowser(*waits)
    with patch("subprocess.Popen", fake):
        pinned().run()
    assert fake.calls == calls
    assert list(temp_folder.iterdir()) == []


def test_locked_files_are_retried(temp_folder):
    real_rmtree = shutil.rmtree
    attempts = []

    def locked_twice(path, ignore_errors):
        attempts.append(path)
        if len(attempts) > 2:
            real_rmtree(path)

    with patch("subprocess.Popen", FakeBrowser(0)), patch("shutil.rmtree", side_effect=locked_twice):
        pinned().run()
    assert len(attempts) == 3
    assert list(temp_folder.iterdir()) == []


def test_profile_that_stays_locked_is_reported(temp_folder):
    with patch("subprocess.Popen", FakeBrowser(0)), patch("shutil.rmtree"), \
            pytest.raises(BrowserError, match="delete it by hand"):
        pinned().run()


def test_snap_browser_gets_a_profile_it_can_write(tmp_path):
    fake = FakeBrowser(0)
    with patch("subprocess.Popen", fake), patch("pathlib.Path.home", return_value=tmp_path):
        pinned(path="/snap/bin/chromium").run()
    assert fake.profile.parent == tmp_path / "snap" / "chromium" / "common"
    assert not fake.profile.exists()
