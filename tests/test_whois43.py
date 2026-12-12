from unittest.mock import patch, MagicMock

import pytest

from domainscope.exceptions import WhoisError, WhoisTimeoutError
from domainscope.helpers.whois43 import WhoisClient

ANSWERS = {
    "whois.iana.org": b"domain:       BG\nwhois:        whois.register.bg\n",
    "whois.register.bg": b"DOMAIN NAME: example.bg\nregistration status: Registered\n",
}


def fake_connection(address, timeout):
    """A fake socket that answers with ANSWERS[server], in two recv() chunks, then b''."""
    data = ANSWERS[address[0]]
    sock = MagicMock()
    sock.__enter__.return_value = sock  # `with ... as sock` gives back the same fake
    sock.recv.side_effect = [data[:10], data[10:], b""]
    return sock


@patch("socket.create_connection", side_effect=fake_connection)
def test_lookup_follows_iana_referral(mock_connect):
    server, text = WhoisClient().lookup("example.bg")

    assert server == "whois.register.bg"
    assert "registration status: Registered" in text
    assert mock_connect.call_args_list[0].args[0] == ("whois.iana.org", 43)


@patch.dict(ANSWERS, {"whois.iana.org": b"% no such TLD\n"})  # restored after the test
@patch("socket.create_connection", side_effect=fake_connection)
def test_no_referral(mock_connect):
    with pytest.raises(WhoisError, match=r"\.zz"):
        WhoisClient().lookup("example.zz")


@pytest.mark.parametrize("error, expected", [
    (TimeoutError("timed out"), WhoisTimeoutError),
    (ConnectionRefusedError("refused"), WhoisError),
])
@patch("socket.create_connection")
def test_socket_errors_are_translated(mock_connect, error, expected):
    mock_connect.side_effect = error
    with pytest.raises(expected):
        WhoisClient().query("whois.example.test", "example.test")
