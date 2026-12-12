import logging
from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def config_file(tmp_path):
    """Every test reads its own (initially missing) config file, never the real user one."""
    path = tmp_path / "config.toml"
    with patch("domainscope.cli.default_config_path", return_value=path), \
            patch("domainscope.helpers.http._user_agent", ""), \
            patch("domainscope.cli.default_stamp_path", return_value=tmp_path / "last-update-check"), \
            patch("domainscope.helpers.update.UpdateChecker.latest", return_value=None):  # never ask GitHub
        yield path


@pytest.fixture(autouse=True)
def log_file(tmp_path):
    """Every test logs to its own temp file, never to the real user log folder."""
    path = tmp_path / "errors.log"
    logger = logging.getLogger("domainscope")
    handlers_before = list(logger.handlers)
    with patch("domainscope.cli.default_log_path", return_value=path):
        yield path
    for handler in logger.handlers[len(handlers_before):]:  # undo setup_logging() calls
        handler.close()
        logger.removeHandler(handler)
