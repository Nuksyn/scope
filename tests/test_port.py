import socket
from unittest.mock import MagicMock, patch

import dns.rdatatype
import pytest

from domainscope.checks.port import PortCheck, PortState, PRESETS, parse_ports
from domainscope.exceptions import PortLookupError
from domainscope.helpers.findings import Severity
from domainscope.render.port import SERVICES

IP = "192.0.2.10"
ADDRESSES = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (IP, 0))]  # what getaddrinfo returns


def fake_socket(banner: bytes | None = None) -> MagicMock:
    """A connected socket; recv() returns the banner, or times out when there is none."""
    sock = MagicMock()
    sock.__enter__.return_value = sock  # `with create_connection(...) as sock` gets the same object
    sock.recv.side_effect = None if banner is not None else TimeoutError()
    sock.recv.return_value = banner
    return sock


def fake_network(by_port: dict):
    """side_effect for create_connection: a socket or an exception, chosen by port."""
    def create_connection(address, timeout):
        outcome = by_port[address[1]]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome
    return create_connection


@patch("socket.getaddrinfo", return_value=ADDRESSES)
@patch("socket.create_connection")
def test_each_state(mock_connect, mock_getaddrinfo):
    mock_connect.side_effect = fake_network({
        22: fake_socket(b"SSH-2.0-OpenSSH_9.6\r\n"),
        80: fake_socket(),
        81: ConnectionRefusedError(),
        82: TimeoutError(),
        83: OSError(113, "No route to host"),
    })
    result = PortCheck("example.com", (22, 80, 81, 82, 83)).run()

    assert result.ip == IP
    assert mock_getaddrinfo.call_args.args[0] == "example.com"
    assert all(call.args[0][0] == IP for call in mock_connect.call_args_list)  # every port on one IP
    states = [(p.port, p.state, p.banner, p.reason) for p in result.ports]
    assert states == [
        (22, PortState.OPEN, "SSH-2.0-OpenSSH_9.6", None),
        (80, PortState.OPEN, None, None),
        (81, PortState.CLOSED, None, None),
        (82, PortState.FILTERED, None, "timed out"),
        (83, PortState.FILTERED, None, "No route to host"),
    ]
    assert result.findings == []  # closed and filtered are data, not problems
    assert result.error is None


@patch("socket.getaddrinfo", return_value=ADDRESSES)
@patch("socket.create_connection")
def test_banner_is_first_line_only_and_tolerates_bad_bytes(mock_connect, mock_getaddrinfo):
    mock_connect.return_value = fake_socket(b"  220 mail.example.com ESMTP \xff\r\n220 more\r\n")
    result = PortCheck("example.com", (25,)).run()

    assert result.ports[0].banner == "220 mail.example.com ESMTP �"


@patch("socket.getaddrinfo", return_value=ADDRESSES)
@patch("socket.create_connection")
def test_banner_control_characters_are_dropped(mock_connect, mock_getaddrinfo):
    mock_connect.return_value = fake_socket(b"SSH-2.0-\x1b[31mEvil\x1b[0m\x07\r\n")
    assert PortCheck("example.com", (22,)).run().ports[0].banner == "SSH-2.0-[31mEvil[0m"


@patch("socket.getaddrinfo", return_value=ADDRESSES)
@patch("socket.create_connection")
def test_empty_banner_is_none(mock_connect, mock_getaddrinfo):
    mock_connect.return_value = fake_socket(b"")  # the service closed without a word
    assert PortCheck("example.com", (80,)).run().ports[0].banner is None


@patch("socket.getaddrinfo", return_value=ADDRESSES)
@patch("socket.create_connection", side_effect=ConnectionRefusedError())
def test_order_kept_and_repeats_dropped(mock_connect, mock_getaddrinfo):
    result = PortCheck("example.com", (443, 22, 80, 22)).run()

    assert [p.port for p in result.ports] == [443, 22, 80]


@patch("socket.getaddrinfo", side_effect=socket.gaierror(-2, "Name or service not known"))
@patch("socket.create_connection")
def test_lookup_failure(mock_connect, mock_getaddrinfo):
    result = PortCheck("nope.example", (80,)).run()

    assert isinstance(result.error, PortLookupError)
    assert result.ports == ()
    assert [f.code for f in result.findings] == ["PORT_LOOKUP_FAILED"]
    assert result.findings[0].severity is Severity.WARNING
    mock_connect.assert_not_called()


def test_presets():
    assert PRESETS["web"] == (80, 443, 8080, 8443)
    assert PRESETS["ssh-ftp"] == (22, 21, 990)
    assert PRESETS["cpanel"][:2] == (2082, 2083)


def test_all_preset_has_every_port_once():
    every = {port for name, ports in PRESETS.items() if name != "all" for port in ports}
    assert set(PRESETS["all"]) == every
    assert len(PRESETS["all"]) == len(every)


def test_every_preset_port_has_a_label():
    assert set(PRESETS["all"]) <= set(SERVICES)
    assert all(1 <= port <= 65535 for ports in PRESETS.values() for port in ports)


@pytest.mark.parametrize("addresses, expected", [
    ([(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 0, 0, 0)), *ADDRESSES], IP),  # IPv4 wins
    ([(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 0, 0, 0))], "2001:db8::1"),  # IPv6-only host
])
@patch("socket.create_connection", side_effect=ConnectionRefusedError())
def test_ipv4_preferred(mock_connect, addresses, expected):
    with patch("socket.getaddrinfo", return_value=addresses):
        assert PortCheck("example.com", (80,)).run().ip == expected



@pytest.mark.parametrize("text, expected", [
    ("80", (80,)), ("22,80,443", (22, 80, 443)), ("8000-8003, 25", (8000, 8001, 8002, 8003, 25)),
])
def test_parse_ports(text, expected):
    assert parse_ports(text) == expected


@pytest.mark.parametrize("text", ["", "http", "80,", "80-", "-80", "0", "70000", "90-80", "1-2000"])
def test_parse_ports_rejects(text):
    with pytest.raises(ValueError):
        parse_ports(text)


def fake_mail_dns(records: dict):
    """DnsResolver().lookup(name, rdtype) answers from {(name, type text): values}; anything else: None."""
    def lookup(name, rdtype, missing_ok=False):
        values = records.get((str(name), dns.rdatatype.to_text(rdtype)))
        return MagicMock(values=values) if values else None
    return lookup


@pytest.mark.parametrize("records, expected", [
    ({("_imaps._tcp.example.com", "SRV"): ("10 0 993 imap.example.net.", "0 0 993 imap0.example.net.")},
     ("imap0.example.net", "SRV _imaps._tcp")),                       # lowest priority wins
    ({("_imaps._tcp.example.com", "SRV"): ("0 0 0 .",),                # "." = not offered: skip it
      ("_submission._tcp.example.com", "SRV"): ("0 1 587 smtp.example.net.",)},
     ("smtp.example.net", "SRV _submission._tcp")),
    ({("mail.example.com", "A"): ("192.0.2.25",)}, ("mail.example.com", "mail.<domain>")),
    ({}, ("example.com", "no SRV or mail.<domain>: the domain itself")),
])
@patch("socket.getaddrinfo", return_value=ADDRESSES)
@patch("socket.create_connection", side_effect=ConnectionRefusedError())
@patch("domainscope.checks.port.DnsResolver")
def test_mail_server_is_found(resolver, mock_connect, mock_getaddrinfo, records, expected):
    resolver.return_value.lookup.side_effect = fake_mail_dns(records)
    result = PortCheck("example.com", (993,), mail_server=True).run()
    assert (result.host, result.host_source) == expected
    mock_getaddrinfo.assert_called_once_with(expected[0], None, type=socket.SOCK_STREAM)


@patch("socket.getaddrinfo", return_value=ADDRESSES)
@patch("socket.create_connection", side_effect=ConnectionRefusedError())
def test_mail_server_ignored_for_an_ip(mock_connect, mock_getaddrinfo):
    result = PortCheck("192.0.2.10", (25,), mail_server=True).run()
    assert (result.host, result.host_source) == ("192.0.2.10", None)
