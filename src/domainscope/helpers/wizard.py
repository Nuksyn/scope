from dataclasses import fields, replace

import questionary

from domainscope.helpers.config import Config

SAVE = "Save and exit"
QUIT = "Quit without saving"


class ConfigWizard:
    """Arrow-key menu that edits a Config: pick a setting, enter its new value, repeat, then save or quit."""

    def __init__(self, config: Config):
        self.config = config

    def run(self) -> Config | None:
        """The edited Config, or None when the user quits (or presses Ctrl+C)."""
        while True:
            choices = [questionary.Choice(f"{f.name} = {getattr(self.config, f.name)!r}", value=f.name)
                       for f in fields(self.config)]
            picked = questionary.select("Setting to change", choices=[*choices, SAVE, QUIT], qmark="[?]").ask()
            if picked == SAVE:
                return self.config
            if picked in (QUIT, None):  # .ask() returns None on Ctrl+C
                return None
            value = self._ask_value(picked)
            if value is not None:
                self.config = replace(self.config, **{picked: value})  # Config is frozen: build a new one

    def _ask_value(self, name: str):
        """Ask for a new value of the setting's type; None when cancelled."""
        current = getattr(self.config, name)
        if isinstance(current, bool):  # before int: bool is a subclass of int
            return questionary.confirm(name, default=current, qmark="[?]").ask()
        if isinstance(current, int):
            answer = questionary.text(name, default=str(current), qmark="[?]",
                                      validate=lambda text: text.isdigit() or "Enter a whole number").ask()
            return None if answer is None else int(answer)
        return questionary.text(name, default=current, qmark="[?]").ask()
