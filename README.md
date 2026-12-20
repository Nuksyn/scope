# Domain Scope

A command-line tool for diagnosing domains: DNS, registration, certificates, websites and ports, with plain-language findings first and the raw data after.

```
$ scope recon example.com
[*] Target :: example.com
════════════ Findings ═══════════════════════════════════════════
[!] SSL_EXPIRING :: The certificate expires in 9 days.
...
```

Runs on Linux, macOS and Windows as a normal user: no root or admin rights, no Homebrew.

## Install

macOS and Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/Nuksyn/scope/master/install.sh -o install.sh
less install.sh   # read it first
bash install.sh
```

The installer puts [uv](https://docs.astral.sh/uv/) and `scope` in `~/.local/bin`, adds that folder to your PATH in `~/.zshrc` or `~/.bashrc` (appended, existing lines untouched), and installs tab completion and the man page. Python is downloaded by uv if needed. Run it again, or `scope update`, to update.

Any OS with uv already installed:

```bash
uv tool install "domainscope @ https://github.com/Nuksyn/scope/archive/master.tar.gz"
```

## Commands

| Command | What it checks |
|---|---|
| `scope recon <domain>` | Quick overall check: whois + dns + ssl + http, root causes first |
| `scope deepscan <domain>` | recon plus DNSSEC and propagation |
| `scope dns <domain>` | Records + DNSSEC chain (`-t ns a mx` for chosen types), `--trace`, `--propagation`, `--dnssec`, `--resolver` |
| `scope whois <domain or IP>` | Registrar, expiry, registry statuses; network owner for an IP |
| `scope ssl <domain>` | Trust, expiry, names covered; `--port` (STARTTLS on 25/587), `--ip` |
| `scope http <domain>` | Redirect chain, timings, headers, cache, mixed content, broken images; `--redirects`, `--cache-test`, `--cloaking`, `--ip` |
| `scope port <domain or IP>` | Open / closed / filtered ports: `-p 22,80,8000-8010`, presets (`--preset mail` tests the mailbox server, `cpanel`, …) |
| `scope connect <host> <port>` | Type to a server like telnet; `--tls` / `--starttls` like `openssl s_client` (e.g. SMTP by hand) |
| `scope open <domain> --ip <IP>` | Opens the site in a real browser from that IP, like a hosts file entry for one window (Chrome, Chromium, Edge or Brave); `--http`, `--port` (e.g. an SSH tunnel) |
| `scope ptr <IP>` | Reverse DNS |
| `scope config` | Edit settings in a menu |
| `scope update` | Install the newest release |

Every check takes `-v` (more detail), `--json` and `--findings` (show what's wrong; hidden by default). Exit codes: `0` fine, `1` problems found, `2` bad input.

`scope open` pins only the domain and its `www.` twin: other host names on the page use normal DNS, and a system proxy may bypass the pin.

Full reference with examples: `man scope`.

## Examples

```bash
scope http example.com --ip 192.0.2.10       # test the site on a specific server
scope open example.com --ip 192.0.2.10       # see it in a browser, no hosts file edit
scope dns example.com --propagation -t A -t MX   # has a DNS change reached every resolver?
scope ssl mail.example.com -p 587             # mail certificate via STARTTLS
scope http example.com --redirects            # do http:// and www end on the same https:// page?
scope dns example.com --json                  # for scripts
```

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
git config core.hooksPath .githooks   # run the tests before every commit
pytest
```
