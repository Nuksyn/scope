"""An interactive TCP session, like telnet or `openssl s_client`: type lines, see what the server sends."""
import socket
import ssl
import threading
import time
from typing import Callable, Iterable, TextIO

import certifi

from domainscope.checks.ssl import smtp_starttls
from domainscope.exceptions import ConnectError, SslError
from domainscope.helpers.log import logged
from domainscope.helpers.printer import printable

CONNECT_TIMEOUT_SECONDS = 5.0
IDLE_SECONDS = 60.0  # an open session with no traffic either way closes after this
DRAIN_SECONDS = 3.0  # after the input ends, how long to keep showing what the server still sends
GREETING_SECONDS = 1.5  # SMTP/POP3/IMAP/FTP greet first, and mail servers reject clients that talk before that
RECEIVE_BYTES = 4096
TLS_PORTS = {443, 465, 563, 636, 853, 990, 993, 995}  # ports that start with TLS (a hint, not enforced)


class Connection:
    """One TCP connection, optionally wrapped in TLS, either at once (tls) or after SMTP STARTTLS."""

    def __init__(self, host: str, port: int, tls: bool = False, starttls: bool = False,
                 timeout: float = CONNECT_TIMEOUT_SECONDS):
        self.host, self.port, self.timeout = host, port, timeout
        self._tls, self._starttls = tls, starttls
        self._sock: socket.socket | None = None
        self.ip: str | None = None

    def open(self) -> list[str]:
        """Connect; returns notes for the user (TLS version, whether the certificate is trusted)."""
        if not (self._tls or self._starttls):
            self._sock = self._plain()
            self._sock.settimeout(None)  # the timeout is for connecting only; silence is the idle watchdog's job
            return []
        try:
            self._sock = self._secure(verify=True)
            trust = "certificate trusted"
        except ssl.SSLCertVerificationError as e:
            # Still useful to talk to it (testing a server is the point): reconnect without checking, and say so.
            self._sock = self._secure(verify=False)
            trust = f"certificate NOT trusted: {e.verify_message}"
        self._sock.settimeout(None)  # as above: a quiet server mustn't look like a closed one
        notes = [f"{self._sock.version()}, {trust}"]
        if self._starttls:
            notes.append("STARTTLS done (greeting and EHLO were sent for you): send EHLO again")
        return notes

    def _plain(self) -> socket.socket:
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except TimeoutError as e:
            raise logged(ConnectError(f"{self.host}:{self.port} timed out after {self.timeout:g} s (filtered?)"), e) from e
        except OSError as e:  # refused, no route, doesn't resolve
            raise logged(ConnectError(f"{self.host}:{self.port}: {e.strerror or e}"), e) from e
        self.ip = sock.getpeername()[0]
        return sock

    def _secure(self, verify: bool) -> ssl.SSLSocket:
        context = ssl.create_default_context(cafile=certifi.where())  # same CA list as `scope ssl`
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        sock = self._plain()
        try:
            if self._starttls:
                smtp_starttls(sock)
            return context.wrap_socket(sock, server_hostname=self.host)
        except ssl.SSLCertVerificationError:
            sock.close()
            raise  # open() retries without verification
        except (ssl.SSLError, SslError, OSError) as e:  # SSLError first: it's a subclass of OSError
            sock.close()
            raise logged(ConnectError(f"TLS failed: {getattr(e, 'reason', None) or e}"), e) from e

    def send_line(self, text: str) -> None:
        self._sock.sendall(text.encode("utf-8") + b"\r\n")  # CRLF: what SMTP, POP3, IMAP and HTTP expect

    def receive(self) -> bytes:
        """The next bytes from the server (waits for them); b"" once the connection is closed."""
        try:
            return self._sock.recv(RECEIVE_BYTES)
        except OSError:  # closed by us meanwhile, or reset by the server
            return b""

    def close(self) -> None:
        try:
            self._sock.shutdown(socket.SHUT_RDWR)  # also wakes up a receive() waiting in the other thread
        except OSError:
            pass
        self._sock.close()


def run_session(connection: Connection, lines: Iterable[str], out: TextIO, on_close: Callable[[], None],
                idle_seconds: float = IDLE_SECONDS) -> None:
    """Show what the server sends (in a background thread) while sending each input line.
    Ends when the input ends (after DRAIN_SECONDS of the server's last words), or when the
    server closes the connection or nothing was sent either way for idle_seconds; those two
    call on_close() (the CLI exits there, since the main thread may be waiting for a line
    that never comes)."""
    we_closed, heard_from_server = threading.Event(), threading.Event()
    last_traffic = [time.monotonic()]  # a list, so both threads can update the one value

    def close_when_idle():
        while (remaining := last_traffic[0] + idle_seconds - time.monotonic()) > 0:
            if we_closed.wait(remaining):  # the session ended some other way
                return
        we_closed.set()
        out.write(f"\n[*] No traffic for {idle_seconds:g} s: closing the connection.\n")
        out.flush()
        connection.close()
        on_close()

    def show_server_output():
        while data := connection.receive():
            last_traffic[0] = time.monotonic()
            heard_from_server.set()
            # untrusted bytes: no terminal escape codes; "\r\n" -> "\n" so lines don't double-space
            out.write(printable(data.decode("utf-8", errors="replace").replace("\r\n", "\n")))
            out.flush()
        if not we_closed.is_set():
            out.write("\n[*] The server closed the connection.\n")
            out.flush()
            on_close()

    reader = threading.Thread(target=show_server_output, daemon=True)
    reader.start()
    threading.Thread(target=close_when_idle, daemon=True).start()
    heard_from_server.wait(timeout=GREETING_SECONDS)  # services that speak first (HTTP doesn't) get to greet
    try:
        for line in lines:
            connection.send_line(line.rstrip("\r\n"))
            last_traffic[0] = time.monotonic()
    except OSError:
        pass  # the server is gone; the reader thread reports it
    reader.join(timeout=DRAIN_SECONDS)  # e.g. piped input: wait for the reply to the last command
    we_closed.set()
    connection.close()
    reader.join()
