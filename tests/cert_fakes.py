"""Throwaway certificates for tests, built with cryptography (no files, no network)."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

KEY = ec.generate_private_key(ec.SECP256R1())  # one key for every test cert: fast, and good enough here


def make_cert(cn: str | None = "example.com", issuer_cn: str = "Test CA", sans=("example.com", "www.example.com"),
              days_left: int = 90, starts_in_days: int = -30, ips=()) -> bytes:
    """A DER-encoded certificate; days_left < 0 means already expired."""
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else
                        [x509.NameAttribute(NameOID.ORGANIZATION_NAME, "No CN Org")])
    builder = (x509.CertificateBuilder()
               .subject_name(subject)
               .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
               .public_key(KEY.public_key())
               .serial_number(0xABC123)
               .not_valid_before(now + timedelta(days=starts_in_days))
               .not_valid_after(now + timedelta(days=days_left, hours=1)))
    names = [x509.DNSName(name) for name in sans] + [x509.IPAddress(ip_address(ip)) for ip in ips]
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(KEY, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
