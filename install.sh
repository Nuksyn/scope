#!/usr/bin/env bash
# Installs Domain Scope (the `scope` command) for the current user: no sudo, no Homebrew.
#   1. installs uv (a Python tool installer) into ~/.local/bin if it's missing
#   2. uv installs `scope` from GitHub (a download, so git isn't needed), with its own Python if needed
#   3. adds ~/.local/bin to PATH in your shell's startup file (appended, never overwritten)
#   4. installs tab completion for `scope` (zsh and bash)
#   5. installs the man page (`man scope`) into ~/.local/share/man
# Re-running it updates `scope` to the latest version.
#
# Usage:   bash install.sh
# Options (environment variables):
#   SCOPE_REF     branch or tag to install (default: master), e.g. SCOPE_REF=v0.3.0 bash install.sh
#   SCOPE_SOURCE  anything else uv can install, e.g. a local folder (overrides SCOPE_REF)
set -euo pipefail

SCOPE_REF="${SCOPE_REF:-master}"
SCOPE_SOURCE="${SCOPE_SOURCE:-domainscope @ https://github.com/Nuksyn/scope/archive/${SCOPE_REF}.tar.gz}"
BIN_DIR="$HOME/.local/bin"
MARKER="# Added by the Domain Scope installer"

say() { printf '[*] %s\n' "$1"; }
fail() { printf '[x] %s\n' "$1" >&2; exit 1; }

[ "$(id -u)" -ne 0 ] || fail "Don't run this with sudo or as root: it installs for your user only."

# 1. uv
export PATH="$BIN_DIR:$PATH"  # this run only, so a uv installed just now is found
if ! command -v uv >/dev/null 2>&1; then
    say "Installing uv into $BIN_DIR"
    # uv's official installer; told not to edit startup files (step 3 does that, once).
    curl -LsSf https://astral.sh/uv/install.sh \
        | env UV_INSTALL_DIR="$BIN_DIR" UV_NO_MODIFY_PATH=1 INSTALLER_NO_MODIFY_PATH=1 sh
fi

# 2. scope (--reinstall picks up the newest version on a re-run, --force replaces the old command)
say "Installing Domain Scope from $SCOPE_SOURCE"
UV_TOOL_BIN_DIR="$BIN_DIR" uv tool install --reinstall --force "$SCOPE_SOURCE"
TOOL_BIN="$BIN_DIR"

# 3. PATH, in the startup file of your login shell ($SHELL), not of this bash script
case "$(basename "${SHELL:-}")" in
    zsh)  RC_FILE="$HOME/.zshrc" ;;
    bash) RC_FILE="$HOME/.bashrc" ;;
    *)    RC_FILE="" ;;
esac

PATH_LINE="export PATH=\"\$PATH:${TOOL_BIN/#$HOME/\$HOME}\""  # literal $PATH/$HOME, expanded when the shell starts

if [ -z "$RC_FILE" ]; then
    say "Unknown shell ${SHELL:-}: add $TOOL_BIN to your PATH yourself."
elif grep -qF "$MARKER" "$RC_FILE" 2>/dev/null; then
    say "PATH already set up in $RC_FILE"
else
    printf '\n%s\n%s\n' "$MARKER" "$PATH_LINE" >> "$RC_FILE"  # >> appends; the file's PATH lines stay as they are
    say "Added $TOOL_BIN to PATH in $RC_FILE"
fi

# macOS Terminal starts bash as a login shell, which reads the first of these files and not
# ~/.bashrc; make that file load ~/.bashrc so the PATH line above takes effect.
if [ "$RC_FILE" = "$HOME/.bashrc" ]; then
    PROFILE="$HOME/.bash_profile"
    for candidate in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
        if [ -f "$candidate" ]; then PROFILE="$candidate"; break; fi
    done
    if ! grep -qF ".bashrc" "$PROFILE" 2>/dev/null; then
        printf '\n%s\n%s\n' "$MARKER" '[ -f "$HOME/.bashrc" ] && . "$HOME/.bashrc"' >> "$PROFILE"
        say "$PROFILE now loads ~/.bashrc"
    fi
fi

# 4. Tab completion, written by Typer (it appends to the same startup file, once). The shell is named
# explicitly: Typer's own guess (from the running processes) fails on some Macs. The variable is
# Typer's switch for "take the shell as an argument". shortcut: it's Typer's test switch, recheck on Typer upgrades.
if [ -n "$RC_FILE" ]; then
    SHELL_NAME="$(basename "$SHELL")"
    say "Installing tab completion for $SHELL_NAME"
    _TYPER_COMPLETE_TEST_DISABLE_SHELL_DETECTION=1 "$TOOL_BIN/scope" --install-completion "$SHELL_NAME" \
        || say "Tab completion failed (scope itself works); retry later: scope --install-completion"
fi

# 5. Man page: it ships inside the package, so ask the installed tool's own Python where it is.
# `man` finds ~/.local/share/man by itself, because ~/.local/bin is on PATH.
MAN_DIR="$HOME/.local/share/man/man1"
mkdir -p "$MAN_DIR"
"$(uv tool dir)/domainscope/bin/python" -c \
    'import sys; from importlib.resources import files; sys.stdout.write(files("domainscope").joinpath("data/scope.1").read_text(encoding="utf-8"))' \
    > "$MAN_DIR/scope.1"
say "Man page installed: man scope"

"$TOOL_BIN/scope" --version
say "Done. Open a new terminal (or run: source $RC_FILE), then try: scope dns example.com"
