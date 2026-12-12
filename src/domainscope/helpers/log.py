import logging
from pathlib import Path

import platformdirs

LOGGER_NAME = "domainscope"
WARN_SIZE_MB = 200


def default_log_path() -> Path:
    """The error log file in the per-OS user log folder (no admin rights needed)."""
    return platformdirs.user_log_path("domainscope", appauthor=False) / "errors.log"


def setup_logging(path: Path) -> None:
    """Send every logged error from the domainscope.* loggers to the log file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.getLogger(LOGGER_NAME).addHandler(handler)


def size_warning(path: Path) -> str | None:
    """Return a warning line if the log has grown past WARN_SIZE_MB (it is never rotated)."""
    if not path.exists():
        return None
    size_mb = path.stat().st_size // (1024 * 1024)
    if size_mb < WARN_SIZE_MB:
        return None
    return f"[!] Error log is {size_mb} MB: {path}"


def logged(error: Exception, cause: Exception | None = None) -> Exception:
    """Log a translated error with the original traceback, then hand it back to be raised:
    raise logged(OurError("..."), e) from e"""
    logging.getLogger(LOGGER_NAME).error("%s", error, exc_info=cause)
    return error
