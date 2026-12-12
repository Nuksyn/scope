from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address
import socket
import ssl

import certifi
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID

from domainscope.exceptions import SslError, SslConnectError, SslTimeoutError, SslHandshakeError
from domainscope.helpers.config import Config
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.log import logged
from domainscope.helpers.target import Target

TIMEOUT_SECONDS = 10.0
STARTTLS_PORTS = {25, 587}  # SMTP: plain text first, TLS only after the STARTTLS command

# OpenSSL verify codes (ssl.SSLCertVerificationError.verify_code) -> finding.
# Expiry (code 10) isn't here: the certificate dates give a better message.
VERIFY_FINDINGS = {
    62: ("SSL_HOSTNAME_MISMATCH", "The certificate isn't valid for this name: browsers will show a security warning."),
    20: ("SSL_CHAIN_INCOMPLETE", "The server doesn't send the intermediate certificate(s). Some browsers cope, "
                                 "many clients (curl, apps, older phones) fail. Install the full chain on the server."),
    18: ("SSL_SELF_SIGNED", "The certificate is self-signed: no browser trusts it."),
    19: ("SSL_UNTRUSTED_ROOT", "The chain ends in a root certificate no browser trusts."),
}


@dataclass(frozen=True)
class CertInfo:
    """The parts of one certificate a support engineer looks at."""
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    sans: tuple[str, ...] = ()
    serial: str = ""

    @classmethod
    def from_der(cls, der: bytes) -> "CertInfo":
        cert = x509.load_der_x509_certificate(der)
        try:
            sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            names = [*sans.get_values_for_type(x509.DNSName),
                     *(str(ip) for ip in sans.get_values_for_type(x509.IPAddress))]
        except x509.ExtensionNotFound:
            names = []
        return cls(
            subject=_name(cert.subject),
            issuer=_name(cert.issuer),
            not_before=cert.not_valid_before_utc,
            not_after=cert.not_valid_after_utc,
            sans=tuple(names),
            serial=format(cert.serial_number, "X"),
        )


@dataclass
class SslResult:
    """One TLS connection: who we talked to, how, and the certificate chain the server sent."""
    target: Target
    port: int
    ip: str | None = None                     # the address actually connected to
    pinned: bool = False                      # True when --ip chose that address
    starttls: bool = False                    # True when TLS started via SMTP STARTTLS
    protocol: str | None = None               # e.g. TLSv1.3
    cipher: str | None = None
    trusted: bool | None = None               # chain + name verified against the certifi CA list
    verify_error: str | None = None           # OpenSSL's reason when not trusted
    certificate: CertInfo | None = None
    chain: tuple[CertInfo, ...] = ()          # the other certificates the server sent, in order
    findings: list[Finding] = field(default_factory=list)
    error: SslError | None = None


@dataclass(frozen=True)
class Handshake:
    """Raw facts from one TLS handshake, before any interpretation."""
    ip: str
    protocol: str
    cipher: str
    chain_der: tuple[bytes, ...]              # as sent by the server, leaf first
    verify_code: int | None = None            # None = verified fine
    verify_error: str | None = None


class SslCheck:
    """Connects with TLS (SNI = the domain), verifies the certificate and reads the chain."""

    def __init__(self, target: Target | str, port: int = 443, ip: IPv4Address | IPv6Address | None = None,
                 warn_days: int = Config.ssl_expiry_warn_days):
        self.target = Target.parse(target) if isinstance(target, str) else target
        self.port = port
        self._ip = ip  # --ip: connect here, but still send and verify the domain name
        self._warn_days = warn_days
        self._starttls = port in STARTTLS_PORTS

    def run(self) -> SslResult:
        result = SslResult(self.target, self.port, pinned=self._ip is not None, starttls=self._starttls)
        try:
            handshake = self._handshake()
        except SslError as e:
            result.error = e
            result.findings.append(Finding(Severity.WARNING, "SSL_CONNECT_FAILED",
                                           f"No TLS connection to {self.target.host}:{self.port}: {e}"))
            return result

        result.ip, result.protocol, result.cipher = handshake.ip, handshake.protocol, handshake.cipher
        result.trusted = handshake.verify_code is None
        result.verify_error = handshake.verify_error
        certs = [CertInfo.from_der(der) for der in handshake.chain_der]
        result.certificate, result.chain = certs[0], tuple(certs[1:])
        result.findings += self._expiry_findings(result.certificate) + self._verify_findings(handshake)
        return result

    def _handshake(self) -> Handshake:
        """Verified handshake first; if verification fails, again without it, to still read the certificate."""
        try:
            return self._connect(verify=True)
        except ssl.SSLCertVerificationError as e:
            handshake = self._connect(verify=False)
            return Handshake(handshake.ip, handshake.protocol, handshake.cipher, handshake.chain_der,
                             e.verify_code, e.verify_message)

    def _connect(self, verify: bool) -> Handshake:
        host = self.target.host
        context = ssl.create_default_context(cafile=certifi.where())  # same CA list on every OS
        if not verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        address = (str(self._ip) if self._ip else host, self.port)
        try:
            with socket.create_connection(address, timeout=TIMEOUT_SECONDS) as sock:
                if self._starttls:
                    _smtp_starttls(sock)
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    return Handshake(
                        ip=tls.getpeername()[0],
                        protocol=tls.version(),
                        cipher=tls.cipher()[0],
                        chain_der=tuple(tls.get_unverified_chain()),  # what the server sent, verified or not
                    )
        except ssl.SSLCertVerificationError:
            raise  # not a failure of the connection: _handshake() retries without verification
        except ssl.SSLError as e:  # must come before OSError: SSLError is a subclass of it
            raise logged(SslHandshakeError(f"TLS handshake failed: {getattr(e, 'reason', None) or e}"), e) from e
        except TimeoutError as e:
            raise logged(SslTimeoutError(f"{address[0]}:{self.port} timed out"), e) from e
        except OSError as e:  # refused, unreachable, name doesn't resolve
            raise logged(SslConnectError(f"can't connect to {address[0]}:{self.port}: {e}"), e) from e

    def _expiry_findings(self, cert: CertInfo) -> list[Finding]:
        now = datetime.now(timezone.utc)
        days_left = (cert.not_after - now).days
        if cert.not_after < now:
            return [Finding(Severity.CRITICAL, "SSL_EXPIRED", f"The certificate expired {-days_left} days ago.")]
        if cert.not_before > now:
            return [Finding(Severity.CRITICAL, "SSL_NOT_YET_VALID", "The certificate isn't valid yet "
                            "(check the server's clock, or the certificate was issued with a future date).")]
        if days_left < self._warn_days:
            return [Finding(Severity.WARNING, "SSL_EXPIRING", f"The certificate expires in {days_left} days.")]
        return []

    @staticmethod
    def _verify_findings(handshake: Handshake) -> list[Finding]:
        code = handshake.verify_code
        if code is None or code == 10:  # verified, or expired (already a finding from the dates)
            return []
        finding_code, message = VERIFY_FINDINGS.get(
            code, ("SSL_UNTRUSTED", f"The certificate isn't trusted: {handshake.verify_error}."))
        return [Finding(Severity.CRITICAL, finding_code, message)]


def _smtp_starttls(sock: socket.socket) -> None:
    """The plain-text SMTP exchange before TLS: greeting, EHLO, STARTTLS (each must succeed)."""
    reader = sock.makefile("rb")  # safe: the server sends nothing more until our TLS hello
    _smtp_expect(reader, "220")   # greeting
    sock.sendall(b"EHLO domainscope\r\n")
    _smtp_expect(reader, "250")
    sock.sendall(b"STARTTLS\r\n")
    _smtp_expect(reader, "220")   # "ready to start TLS"


def _smtp_expect(reader, code: str) -> None:
    """Read one SMTP reply ("250-..." lines continue it, "250 ..." ends it) and check its code."""
    while True:
        line = reader.readline().decode("ascii", errors="replace").strip()
        if not line:
            raise SslHandshakeError("the mail server closed the connection before STARTTLS")
        if line[3:4] != "-":
            break
    if not line.startswith(code):
        raise SslHandshakeError(f"STARTTLS failed, the mail server answered: {line}")


def _name(name: x509.Name) -> str:
    """CN if present (what people recognise), else the full name, e.g. 'O=Example Org,C=US'."""
    common_names = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(common_names[0].value) if common_names else name.rfc4514_string()
