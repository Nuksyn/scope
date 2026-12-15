from enum import Enum
from contextlib import contextmanager

from rich.console import Console
from rich.theme import Theme
from rich.text import Text
from rich.rule import Rule
from rich.table import Table
from rich.segment import Segment, Segments

from domainscope.helpers.findings import Severity, Finding


class Status(Enum):
    """Result status class, acts as mapper for the sign depending on the status type"""
    OK = "[+]"
    WARN = "[!]"
    FAIL = "[x]"
    ABSENT = "[-]"
    INFO = "[*]"

    @classmethod
    def from_bool(cls, ok):
        if ok:
            return cls.OK
        return cls.FAIL

    @classmethod
    def from_severity(cls, severity: Severity):
        """Return the marker Status for a finding's Severity."""
        severity_mapper = {
            Severity.CRITICAL: cls.FAIL,
            Severity.WARNING: cls.WARN,
            Severity.INFO: cls.INFO,
        }
        return severity_mapper[severity]


THEME = Theme({
    "label":  "#6CA8D9",
    "value":  "#00E5FF",
    "dim":    "#8DA1B3",
    "header": "bold #BD93F9",
    "ok":     "#50FA7B",
    "warn":   "#FFB86C",
    "fail":   "#FF5555",
    "absent": "#FF5555",
    "info":   "#8BE9FD",
    "title":  "#98FF98",  # mint green
})

HEADER_LEAD = "════════════ "
HEADER_WIDTH = 90


class Printer:
    """Prints all terminal output: sections, status lines and prompts."""

    def __init__(self):
        self._console = Console(theme=THEME, highlight=False)
        self._console.width = min(HEADER_WIDTH, self._console.width)
        self._rows = []

    def _rule(self, title=""):
        self._console.print(Rule(title, style="header", align="left", characters="═"))

    def _header(self, title):
        title_formatted = Text.assemble((HEADER_LEAD, "header"), (title, "title"))
        self._rule(title_formatted)

    def _footer(self):
        self._rule()
        self._console.print()

    @contextmanager
    def section(self, title):
        self._rows = []
        try:
            yield
        finally:
            self._header(title)
            self._print_grid(self._rows)
            self._footer()

    def line(self, label, value, status=None):
        self._rows.append((status, label, value))

    def finding(self, finding: Finding):
        """Add one finding as a row: marker from severity, code as label, message as value."""
        self.line(status=Status.from_severity(finding.severity), label=finding.code, value=finding.message)

    def target(self, value):
        self.note("Target", value)

    def banner(self, art, subtitle):
        """The logo: big letters in the section-border style, the subtitle in the title style."""
        self._console.print(Text(art, style="header"), Text(subtitle, style="title"), sep="")

    def note(self, label, value, status=Status.INFO):
        """One row printed at once, outside any section."""
        self._print_grid([(status, label, value)])

    def _grid(self, rows):
        """Builds the grid from the given rows."""
        grid = Table.grid(padding=(0, 1))
        grid.add_column(no_wrap=True)
        grid.add_column(style="label", no_wrap=True)
        grid.add_column(no_wrap=True)
        grid.add_column(style="value", overflow="fold")  # wrap long values, never cut them with "…"
        for status, label, value in rows:
            marker = Text(status.value, style=status.name.lower()) if status else Text("")
            grid.add_row(marker, Text(printable(label)), Text("::"), Text(printable(value)))
        return grid

    def _print_grid(self, rows):
        """Print the grid without the trailing spaces Rich pads short rows with
        (invisible in the terminal, but they end up in copied or redirected output)."""
        segments = []
        for line in self._console.render_lines(self._grid(rows), pad=False):
            segments += _rstrip(line) + [Segment.line()]
        self._console.print(Segments(segments))


def _rstrip(line: list[Segment]) -> list[Segment]:
    """Drop the trailing whitespace of one rendered line (a list of styled text pieces)."""
    while line and not line[-1].text.rstrip():
        line.pop()
    if line:
        last = line[-1]
        line[-1] = Segment(last.text.rstrip(), last.style)
    return line


def printable(value) -> str:
    """Drop control characters (e.g. ESC) from network data: Text stops markup, not terminal escape codes."""
    return "".join(char for char in str(value) if char.isprintable() or char == "\n")
