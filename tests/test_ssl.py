from ipaddress import ip_address
from unittest.mock import patch, MagicMock
import io
import ssl

import pytest

from domainscope.checks.ssl import SslCheck, CertInfo, Handshake, _smtp_starttls
from domainscope.exceptions import SslConnectError, SslTimeoutError, SslHandshakeError
from tests.cert_fakes import make_cert

LEAF = make_cert()
INTERMEDIATE = make_cert(cn="Test Intermediate", issuer_cn="Test Root", sans=())


def handshake(*chain: bytes) -> Handshake:
    return Handshake("192.0.2.10", "TLSv1.3", "TLS_AES_256_GCM_SHA384", chain or (LEAF, INTERMEDIATE))


def verify_error(code: int, message: str) -> ssl.SSLCertVerificationError:
    error = ssl.SSLCertVerificationError(message)
    error.verify_code, error.verify_message = code, message
    return error


def codes(result) -> list[str]:
    return [finding.code for finding in result.findings]


def test_cert_info_from_der():
    info = CertInfo.from_der(make_cert(ips=("192.0.2.1",)))
    assert (info.subject, info.issuer, info.serial) == ("example.com", "Test CA", "ABC123")
    assert info.sans == ("example.com", "www.example.com", "192.0.2.1")


def test_cert_without_cn_or_sans():
    info = CertInfo.from_der(make_cert(cn=None, sans=()))
    assert (info.subject, info.sans) == ("O=No CN Org", ())


@patch.object(SslCheck, "_connect")
def test_trusted_certificate(mock_connect):
    mock_connect.return_value = handshake()
    result = SslCheck("example.com").run()

    assert (result.trusted, result.protocol, result.ip) == (True, "TLSv1.3", "192.0.2.10")
    assert result.certificate.subject == "example.com"
    assert [cert.subject for cert in result.chain] == ["Test Intermediate"]
    assert result.findings == []
    mock_connect.assert_called_once_with(verify=True)


@pytest.mark.parametrize("code, expected", [
    (62, ["SSL_HOSTNAME_MISMATCH"]),
    (20, ["SSL_CHAIN_INCOMPLETE"]),
    (18, ["SSL_SELF_SIGNED"]),
    (19, ["SSL_UNTRUSTED_ROOT"]),
    (99, ["SSL_UNTRUSTED"]),
    (10, []),  # expired: the dates give that finding (none here, the fake cert is valid)
])
@patch.object(SslCheck, "_connect")
def test_untrusted_retries_without_verification(mock_connect, code, expected):
    mock_connect.side_effect = [verify_error(code, "some reason"), handshake(LEAF)]
    result = SslCheck("example.com").run()

    assert result.trusted is False
    assert result.verify_error == "some reason"
    assert result.certificate.subject == "example.com"  # still read, from the second handshake
    assert codes(result) == expected
    assert [call.kwargs for call in mock_connect.call_args_list] == [{"verify": True}, {"verify": False}]


@pytest.mark.parametrize("cert, warn_days, expected", [
    (make_cert(days_left=-2), 14, ["SSL_EXPIRED"]),
    (make_cert(days_left=5), 14, ["SSL_EXPIRING"]),
    (make_cert(days_left=5), 3, []),
    (make_cert(starts_in_days=2), 14, ["SSL_NOT_YET_VALID"]),
])
@patch.object(SslCheck, "_connect")
def test_date_findings(mock_connect, cert, warn_days, expected):
    mock_connect.return_value = handshake(cert)
    assert codes(SslCheck("example.com", warn_days=warn_days).run()) == expected


@patch.object(SslCheck, "_connect")
def test_connection_failure_becomes_error_and_finding(mock_connect):
    mock_connect.side_effect = SslTimeoutError("timed out")
    result = SslCheck("example.com").run()
    assert isinstance(result.error, SslTimeoutError)
    assert codes(result) == ["SSL_CONNECT_FAILED"]


# _connect() itself: socket and TLS layers faked, to check the address and the error translation.

@pytest.mark.parametrize("raised, expected", [
    (ssl.SSLError(1, "wrong version number"), SslHandshakeError),
    (TimeoutError("timed out"), SslTimeoutError),
    (ConnectionRefusedError("refused"), SslConnectError),
    (verify_error(62, "mismatch"), ssl.SSLCertVerificationError),  # passed through for the retry
])
@patch("socket.create_connection")
def test_connect_errors(mock_socket, raised, expected):
    mock_socket.side_effect = raised
    with pytest.raises(expected):
        SslCheck("example.com")._connect(verify=True)


@patch("ssl.SSLContext.wrap_socket")
@patch("socket.create_connection")
def test_pinned_ip_keeps_domain_as_sni(mock_socket, mock_wrap):
    tls = mock_wrap.return_value.__enter__.return_value
    tls.getpeername.return_value = ("192.0.2.99", 443)
    tls.version.return_value, tls.cipher.return_value = "TLSv1.3", ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)
    tls.get_unverified_chain.return_value = [LEAF]

    result = SslCheck("example.com", port=8443, ip=ip_address("192.0.2.99")).run()

    mock_socket.assert_called_once_with(("192.0.2.99", 8443), timeout=10.0)
    assert mock_wrap.call_args.kwargs["server_hostname"] == "example.com"
    assert (result.ip, result.cipher) == ("192.0.2.99", "TLS_AES_128_GCM_SHA256")


def fake_smtp(replies: bytes) -> MagicMock:
    """A fake socket whose makefile() reads the server's replies from a byte string."""
    sock = MagicMock()
    sock.makefile.return_value = io.BytesIO(replies)
    return sock


def test_starttls_exchange():
    sock = fake_smtp(b"220 mx ready\r\n250-mx hello\r\n250-PIPELINING\r\n250 STARTTLS\r\n220 go ahead\r\n")
    _smtp_starttls(sock)
    assert [call.args[0] for call in sock.sendall.call_args_list] == [b"EHLO domainscope\r\n", b"STARTTLS\r\n"]


@pytest.mark.parametrize("replies, message", [
    (b"220 mx ready\r\n250 mx hello\r\n454 TLS not available\r\n", "454 TLS not available"),
    (b"554 go away\r\n", "554 go away"),
    (b"220 mx ready\r\n", "closed the connection"),
])
def test_starttls_failures(replies, message):
    with pytest.raises(SslHandshakeError, match=message):
        _smtp_starttls(fake_smtp(replies))


@pytest.mark.parametrize("port, expected", [(25, True), (587, True), (465, False), (443, False)])
def test_starttls_only_on_smtp_ports(port, expected):
    assert SslCheck("example.com", port=port)._starttls is expected
