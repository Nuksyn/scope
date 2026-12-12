import socket

from domainscope.exceptions import WhoisError, WhoisTimeoutError
from domainscope.helpers.log import logged

IANA_SERVER = "whois.iana.org"  # knows every TLD's WHOIS server
PORT = 43
TIMEOUT_SECONDS = 10.0


class WhoisClient:
    """Classic WHOIS over TCP port 43: plain text in, plain text out (no fixed format)."""

    def lookup(self, name: str) -> tuple[str, str]:
        """Ask IANA which server handles the TLD, then ask that server. Returns (server, raw text)."""
        tld = name.rsplit(".", 1)[-1]
        server = _referral(self.query(IANA_SERVER, tld))
        if not server:
            raise WhoisError(f"no WHOIS server for .{tld}")
        return server, self.query(server, name)

    def query(self, server: str, text: str) -> str:
        try:
            with socket.create_connection((server, PORT), timeout=TIMEOUT_SECONDS) as sock:
                sock.sendall(f"{text}\r\n".encode())
                chunks = []
                while chunk := sock.recv(4096):  # the server closes the connection when done
                    chunks.append(chunk)
        except TimeoutError as e:  # socket.timeout is an alias of TimeoutError since 3.10
            raise logged(WhoisTimeoutError(f"WHOIS server {server} timed out"), e) from e
        except OSError as e:       # DNS failure, connection refused, reset...
            raise logged(WhoisError(f"WHOIS server {server} failed: {e}"), e) from e
        return b"".join(chunks).decode("utf-8", errors="replace")


def _referral(iana_answer: str) -> str | None:
    """The 'whois:' (or 'refer:') line in IANA's answer names the TLD's WHOIS server."""
    for line in iana_answer.splitlines():
        key, _, value = line.partition(":")
        if key.strip().lower() in ("whois", "refer") and value.strip():
            return value.strip()
    return None
