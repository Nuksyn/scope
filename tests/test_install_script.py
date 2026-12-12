"""install.sh in a throwaway home folder, with a fake `uv` (no network, nothing really installed)."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).parent.parent / "install.sh"
REAL_SCOPE = Path(sys.executable).parent / "scope"  # the venv's own `scope`, stands in for the installed one
FAKE_UV = """#!/bin/sh
# `uv tool install` links the real scope into the folder the installer asks for;
# `uv tool dir` gives a tools folder whose domainscope/bin/python is this test's Python.
case "$*" in
    "tool install"*) mkdir -p "$UV_TOOL_BIN_DIR"; ln -sf "$REAL_SCOPE" "$UV_TOOL_BIN_DIR/scope" ;;
    "tool dir")      mkdir -p "$HOME/tools/domainscope/bin"
                     # a wrapper, not a symlink: a symlinked venv Python loses its venv
                     printf '#!/bin/sh\nexec "%s" "$@"\n' "$REAL_PYTHON" > "$HOME/tools/domainscope/bin/python"
                     chmod +x "$HOME/tools/domainscope/bin/python"
                     echo "$HOME/tools" ;;
esac
"""

pytestmark = pytest.mark.skipif(os.name == "nt", reason="install.sh is for macOS and Linux")


@pytest.fixture
def home(tmp_path):
    (tmp_path / "home").mkdir()
    return tmp_path / "home"


def run_installer(home: Path, tmp_path: Path, shell: str) -> subprocess.CompletedProcess:
    tools = tmp_path / "tools"
    tools.mkdir(exist_ok=True)
    (tools / "uv").write_text(FAKE_UV)
    (tools / "uv").chmod(0o755)
    # Typer names the shell after the process, so a shell missing here (zsh on Linux) is bash under that name.
    shell_path = shutil.which(shell) or str(tools / shell)
    if not Path(shell_path).exists():
        os.symlink(shutil.which("bash"), shell_path)
    env = {"HOME": str(home), "SHELL": shell_path, "REAL_SCOPE": str(REAL_SCOPE), "REAL_PYTHON": sys.executable,
           "PATH": f"{tools}:/usr/bin:/bin"}
    return subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)


def test_zsh_appends_path_and_completion_once(home, tmp_path):
    (home / ".zshrc").write_text('export PATH="/opt/mine:$PATH"\n')
    first = run_installer(home, tmp_path, "zsh")
    assert first.returncode == 0, first.stderr
    run_installer(home, tmp_path, "zsh")  # a re-run (the update path) adds nothing new

    zshrc = (home / ".zshrc").read_text()
    assert zshrc.startswith('export PATH="/opt/mine:$PATH"\n')  # the user's own PATH line is untouched
    assert zshrc.count('export PATH="$PATH:$HOME/.local/bin"') == 1
    assert zshrc.count("autoload -Uz compinit") == 1
    assert (home / ".zfunc" / "_scope").exists()
    assert (home / ".local/share/man/man1/scope.1").read_text().count(".SH EXAMPLES") == 1  # the real man page


def test_bash_uses_bashrc_and_existing_profile(home, tmp_path):
    (home / ".profile").write_text("# the user's profile\n")
    result = run_installer(home, tmp_path, "bash")
    assert result.returncode == 0, result.stderr

    assert 'export PATH="$PATH:$HOME/.local/bin"' in (home / ".bashrc").read_text()
    assert "scope.sh" in (home / ".bashrc").read_text()  # Typer's completion line
    assert '. "$HOME/.bashrc"' in (home / ".profile").read_text()
    assert not (home / ".bash_profile").exists()  # creating it would stop bash reading ~/.profile
