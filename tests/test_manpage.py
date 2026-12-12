from importlib.resources import files

import typer

from domainscope.checks.port import PRESETS
from domainscope.cli import app

MAN_PAGE = files("domainscope").joinpath("data/scope.1").read_text(encoding="utf-8")  # as installed


def test_every_command_has_a_section():
    commands = typer.main.get_command(app).commands
    missing = [name for name in commands if f".SS {name} " not in MAN_PAGE]
    assert missing == [], f"add these commands to src/domainscope/data/scope.1: {missing}"


def test_every_port_preset_is_listed():
    roff_names = {name: name.replace("-", "\\-") for name in PRESETS}  # roff writes a hyphen as \-
    missing = [name for name, roff in roff_names.items() if f".B {roff}\n" not in MAN_PAGE]
    assert missing == [], f"add these presets to src/domainscope/data/scope.1: {missing}"
