from unittest.mock import patch, MagicMock

from domainscope.helpers.config import Config
from domainscope.helpers.wizard import ConfigWizard, SAVE, QUIT


def answers(*values):
    """Fake questionary prompts: each prompt's .ask() returns the next value in order."""
    replies = iter(values)
    return lambda *args, **kwargs: MagicMock(ask=lambda: next(replies))


@patch("domainscope.helpers.wizard.questionary.text")
@patch("domainscope.helpers.wizard.questionary.confirm")
@patch("domainscope.helpers.wizard.questionary.select")
def test_edits_each_type_then_saves(select, confirm, text):
    select.side_effect = answers("show_findings", "ssl_expiry_warn_days", "user_agent", SAVE)
    confirm.side_effect = answers(False)
    text.side_effect = answers("7", "Mozilla/5.0 (test)")
    assert ConfigWizard(Config()).run() == Config(show_findings=False, ssl_expiry_warn_days=7,
                                                 user_agent="Mozilla/5.0 (test)")


@patch("domainscope.helpers.wizard.questionary.text")
@patch("domainscope.helpers.wizard.questionary.select")
def test_cancelled_value_keeps_the_old_one(select, text):
    select.side_effect = answers("domain_expiry_warn_days", SAVE)
    text.side_effect = answers(None)  # Ctrl+C inside the value prompt
    assert ConfigWizard(Config()).run() == Config()


@patch("domainscope.helpers.wizard.questionary.select")
def test_quit_and_ctrl_c_save_nothing(select):
    select.side_effect = answers(QUIT, None)
    assert ConfigWizard(Config()).run() is None
    assert ConfigWizard(Config()).run() is None


@patch("domainscope.helpers.wizard.questionary.text")
@patch("domainscope.helpers.wizard.questionary.select")
def test_number_prompt_rejects_non_digits(select, text):
    select.side_effect = answers("ssl_expiry_warn_days", QUIT)
    text.side_effect = answers("3")
    ConfigWizard(Config()).run()
    validate = text.call_args.kwargs["validate"]
    assert validate("14") is True
    assert validate("-1") == validate("abc") == "Enter a whole number"
