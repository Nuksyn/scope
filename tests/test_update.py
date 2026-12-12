"""helpers/update.py, written in unittest style (the project's 1-in-8 unittest file)."""
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx

from domainscope.helpers.http import make_client
from domainscope.helpers.update import UpdateChecker, ARCHIVE_URL, CHECK_EVERY_SECONDS

# conftest.py patches UpdateChecker.latest for every test (so no test asks GitHub); keep the real one here.
REAL_LATEST = UpdateChecker.latest


def github(tags=None, status=200):
    """A fake GitHub tags API: answers with these tag names (or an error status)."""
    def handler(request):
        return httpx.Response(status, json=[{"name": name} for name in tags or []])
    return make_client(httpx.MockTransport(handler))


class LatestTest(unittest.TestCase):
    def latest(self, client):
        return REAL_LATEST(UpdateChecker(http=client))

    def test_picks_the_highest_release_tag(self):
        tags = ["v0.2.0-legacy", "v0.10.0", "v0.9.3", "nightly", "v0.3.0"]
        self.assertEqual(self.latest(github(tags)), "v0.10.0")  # by numbers, not as text ("v0.9" > "v0.1")

    def test_no_release_tags(self):
        self.assertIsNone(self.latest(github(["v0.2.0-legacy"])))

    def test_github_unreachable_or_refusing(self):
        self.assertIsNone(self.latest(github(status=403)))  # e.g. the API rate limit
        def offline(request):
            raise httpx.ConnectError("no network")
        self.assertIsNone(self.latest(make_client(httpx.MockTransport(offline))))


class NewerTest(unittest.TestCase):
    @patch("domainscope.helpers.update.installed_version", return_value=(0, 3, 0))
    def test_only_a_higher_version_counts(self, _installed):
        for tag, expected in [("v0.3.1", "v0.3.1"), ("v0.3.0", None), ("v0.2.9", None)]:
            with self.subTest(tag=tag), patch.object(UpdateChecker, "latest", return_value=tag):
                self.assertEqual(UpdateChecker().newer(), expected)


class DueTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.stamp = Path(self.folder.name) / "cache" / "last-update-check"

    def tearDown(self):
        self.folder.cleanup()

    def test_once_a_day(self):
        self.assertTrue(UpdateChecker.due(self.stamp))   # never checked: due, and the clock starts
        self.assertFalse(UpdateChecker.due(self.stamp))  # same day: not again
        day_ago = time.time() - CHECK_EVERY_SECONDS - 1
        os.utime(self.stamp, (day_ago, day_ago))
        self.assertTrue(UpdateChecker.due(self.stamp))


class InstallCommandTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.prefix = Path(self.folder.name)

    def tearDown(self):
        self.folder.cleanup()

    def test_uv_tool_install_gets_the_tag_archive(self):
        (self.prefix / "uv-receipt.toml").write_text("")
        with patch("sys.prefix", str(self.prefix)), patch("shutil.which", return_value="/home/me/.local/bin/uv"):
            command = UpdateChecker.install_command("v0.4.0")
        self.assertEqual(command[:5], ["/home/me/.local/bin/uv", "tool", "install", "--reinstall", "--force"])
        self.assertEqual(command[5], "domainscope @ " + ARCHIVE_URL.format(tag="v0.4.0"))

    def test_not_installed_by_uv(self):
        with patch("sys.prefix", str(self.prefix)):  # no uv-receipt.toml: e.g. a development venv
            self.assertIsNone(UpdateChecker.install_command("v0.4.0"))
