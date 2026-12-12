from datetime import datetime, timezone

from domainscope.helpers.printer import Printer


def optional(printer: Printer, label: str, value: str | None) -> None:
    """A row only when there is a value (many fields are often missing)."""
    if value:
        printer.line(label, value)


def day(value: datetime | None) -> str | None:
    return f"{value:%Y-%m-%d}" if value else None


def days_left(expires: datetime) -> str:
    days = (expires - datetime.now(timezone.utc)).days
    return f"in {days} days" if days >= 0 else f"{-days} days ago"
