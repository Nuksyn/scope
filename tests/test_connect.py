"""helpers/connect.py against a tiny SMTP-like server on 127.0.0.1 (local only, no internet)."""
from io import StringIO
import socket
import threading

import pytest

from domainscope.exceptions import ConnectError
from domainscope.helpers.connect import Connection, run_session


def local_server(script) -> int:
    """Start a one-connection server running `script(conn)` in a thread; returns its port."""
    listener = socket.create_server(("127.0.0.1", 0))  # port 0: the OS picks a free one

    def serve():
        conn, _ = listener.accept()
        with conn, listener:
            script(conn)
    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


def smtp_like(conn):
    """Greets, answers each line, says bye to QUIT and closes."""
    conn.sendall(b"220 hello \x1b[31mthere\r\n")  # an escape code a server could send
    reader = conn.makefile("rb")
    for line in reader:
        command = line.decode().strip()
        if command == "QUIT":
            conn.sendall(b"221 bye\r\n")
            return
        conn.sendall(f"250 got {command}\r\n".encode())


def session(port, lines):
    connection = Connection("127.0.0.1", port)
    connection.open()
    out, closed = StringIO(), []
    run_session(connection, lines, out, on_close=lambda: closed.append(True))
    return out.getvalue(), closed


def test_lines_go_out_with_crlf_and_replies_come_back():
    text, closed = session(local_server(smtp_like), ["EHLO me\n", "QUIT\n"])
    assert "220 hello [31mthere\n" in text  # the ESC character is dropped, the rest kept
    assert "250 got EHLO me\n" in text
    assert "221 bye\n" in text
    assert "The server closed the connection." in text and closed == [True]


def test_input_ending_first_closes_quietly(monkeypatch):
    monkeypatch.setattr("domainscope.helpers.connect.DRAIN_SECONDS", 0.3)  # don't wait the full 3 s
    def silent_after_greeting(conn):
        conn.sendall(b"220 hi\r\n")
        conn.recv(100)  # waits until the client closes
    text, closed = session(local_server(silent_after_greeting), [])
    assert "220 hi" in text
    assert "server closed" not in text and closed == []


def test_silence_closes_the_session():
    def silent(conn):
        conn.recv(100)  # says nothing, waits until the client closes
    connection = Connection("127.0.0.1", local_server(silent))
    connection.open()
    out, closed, stop = StringIO(), [], threading.Event()

    def user_typing_nothing():  # like a terminal where nobody types: blocks until the session ends
        stop.wait(5)
        yield from ()
    run_session(connection, user_typing_nothing(), out, on_close=lambda: (closed.append(True), stop.set()),
                idle_seconds=0.3)
    assert "No traffic for 0.3 s" in out.getvalue() and closed == [True]



def test_quiet_server_outlasts_the_connect_timeout():
    def slow_greeting(conn):
        threading.Event().wait(0.5)  # longer than the 0.2 s connect timeout below
        conn.sendall(b"220 late hello\r\n")
    connection = Connection("127.0.0.1", local_server(slow_greeting), timeout=0.2)
    connection.open()
    assert connection.receive() == b"220 late hello\r\n"  # before the fix: b"" (looked like "server closed")
    connection.close()


def test_refused_port_is_a_connect_error():
    probe = socket.create_server(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()  # nothing listens there any more
    with pytest.raises(ConnectError):
        Connection("127.0.0.1", port).open()
