from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
import socket

import dns.rdatatype

from domainscope.exceptions import PortError, PortLookupError, DnsError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.log import logged
from domainscope.helpers.resolver import DnsResolver
from domainscope.helpers.target import Target, DomainTarget

CONNECT_TIMEOUT_SECONDS = 3.0   # a filtered port answers nothing, so every run waits this long once
BANNER_TIMEOUT_SECONDS = 1.5   # services that greet first (SSH, FTP, SMTP, POP3, IMAP) do so at once
BANNER_MAX_BYTES = 200
MAX_WORKERS = 20
MAX_PORTS = 1000  # one run; a bigger scan is out of scope for a support tool

PRESETS = {
    "web": (80, 443, 8080, 8443),                          # 8080/8443: alternative HTTP/HTTPS (proxies, app servers, Plesk)
    "cpanel": (2082, 2083, 2086, 2087, 2095, 2096, 2077, 2078),  # cPanel, WHM, webmail, Web Disk (plain, SSL)
    "plesk": (8443, 8880, 8447),                           # panel HTTPS, panel HTTP, updates
    "directadmin": (2222,),
    "dns": (53, 853),                                      # TCP only: DNS over TCP, DNS over TLS
    "mail": (25, 465, 587, 2525, 110, 995, 143, 993, 4190),
    "ssh-ftp": (22, 21, 990),
    "db": (3306, 5432, 1433, 27017, 6379),
    "remote": (3389, 5900),                                # RDP, VNC
}
PRESETS["all"] = tuple(dict.fromkeys(port for ports in PRESETS.values() for port in ports))  # every port above, once


def parse_ports(text: str) -> tuple[int, ...]:
    """--ports text -> port numbers: "80,443,8000-8010" (spaces allowed). Raises ValueError on bad input."""
    ports = []
    for part in text.replace(" ", "").split(","):
        first, dash, last = part.partition("-")  # "8000-8010" -> ("8000", "-", "8010"); "80" -> ("80", "", "")
        if not first.isdigit() or (dash and not last.isdigit()):  # "80-" has a dash but no end
            raise ValueError(f"{part!r} is not a port or a range like 8000-8010")
        start, end = int(first), int(last or first)
        if not 1 <= start <= end <= 65535:
            raise ValueError(f"{part!r}: ports go from 1 to 65535, low to high")
        ports.extend(range(start, end + 1))
    if len(ports) > MAX_PORTS:
        raise ValueError(f"{len(ports)} ports: at most {MAX_PORTS} per run")
    return tuple(ports)


class PortState(Enum):
    OPEN = "open"            # the connection was accepted
    CLOSED = "closed"        # the host answered "nothing listens here" (refused)
    FILTERED = "filtered"    # no answer at all (firewall dropping it) or another network error


@dataclass(frozen=True)
class PortStatus:
    """The state of one TCP port."""
    port: int
    state: PortState
    banner: str | None = None   # the service's first line, if it sent one (untrusted text)
    reason: str | None = None   # why it counts as filtered


@dataclass
class PortResult:
    """TCP reachability of several ports, all tested on the same IP."""
    target: Target
    host: str | None = None     # the name actually tested: the target, or its mail server (mail_server)
    host_source: str | None = None  # mail_server: how that server was found
    ip: str | None = None
    ports: tuple[PortStatus, ...] = ()
    findings: list[Finding] = field(default_factory=list)
    error: PortError | None = None


class PortCheck:
    """Tries a TCP connection to each port (in parallel) and reads a banner from open ones."""

    def __init__(self, target: Target | str, ports: tuple[int, ...], mail_server: bool = False):
        """mail_server: test the server mail apps use (see _mail_host) instead of the domain itself."""
        self.target = Target.parse(target) if isinstance(target, str) else target
        self.ports = tuple(dict.fromkeys(ports))  # drop repeats, keep the given order
        self._mail_server = mail_server and isinstance(self.target, DomainTarget)  # an IP is the server already

    def run(self) -> PortResult:
        result = PortResult(self.target)
        try:
            if self._mail_server:
                result.host, result.host_source = self._mail_host()
            else:
                result.host = self.target.host
            result.ip = self._resolve(result.host)
        except PortError as e:
            result.error = e
            result.findings.append(Finding(Severity.WARNING, "PORT_LOOKUP_FAILED",
                                           f"Can't test any port: {e}"))
            return result
        with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(self.ports))) as pool:
            # map() hands results back in the order of the ports, whichever finishes first
            result.ports = tuple(pool.map(lambda port: _probe(result.ip, port), self.ports))
        return result

    def _mail_host(self) -> tuple[str, str]:
        """The server mail apps use (POP/IMAP/sending), and how it was found. Not the MX: that's often
        only an incoming filter. In order: an SRV record (RFC 6186, the standard way to publish it),
        mail.<domain> if it exists (the usual convention), else the domain itself."""
        resolver, name = DnsResolver(), self.target.name
        try:
            for service in ("_imaps._tcp", "_submission._tcp"):
                records = resolver.lookup(f"{service}.{name}", dns.rdatatype.SRV, missing_ok=True)
                # SRV value: "priority weight port target."; a target of "." means "not offered here"
                targets = sorted((int(v.split()[0]), v.split()[3]) for v in records.values) if records else []
                usable = [host for _, host in targets if host != "."]
                if usable:
                    return usable[0].rstrip("."), f"SRV {service}"
            mail = f"mail.{name}"
            for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                if resolver.lookup(mail, rdtype, missing_ok=True):
                    return mail, "mail.<domain>"
        except DnsError as e:  # already logged by the resolver
            raise PortLookupError(f"{self.target.host}: mail server lookup failed: {e}") from e
        return self.target.host, "no SRV or mail.<domain>: the domain itself"

    def _resolve(self, host: str) -> str:
        """One address, so every port is tested on the same IP: IPv4 when the host has one
        (predictable across machines), otherwise its first IPv6 address."""
        try:
            addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError as e:  # socket.gaierror is a subclass
            raise logged(PortLookupError(f"{host} doesn't resolve: {e}"), e) from e
        ipv4 = [address for address in addresses if address[0] == socket.AF_INET]
        return (ipv4 or addresses)[0][4][0]  # (family, type, proto, canonname, sockaddr) -> sockaddr's IP


def _probe(ip: str, port: int) -> PortStatus:
    """Connect once; a refused or unanswered port is a normal result, so it isn't logged."""
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT_SECONDS) as sock:
            return PortStatus(port, PortState.OPEN, banner=_read_banner(sock))
    except ConnectionRefusedError:
        return PortStatus(port, PortState.CLOSED)
    except TimeoutError:
        return PortStatus(port, PortState.FILTERED, reason="timed out")
    except OSError as e:  # e.g. host or network unreachable
        return PortStatus(port, PortState.FILTERED, reason=e.strerror or str(e))


def _read_banner(sock: socket.socket) -> str | None:
    """The first line the service sends by itself, or None if it waits for the client (e.g. HTTP)."""
    sock.settimeout(BANNER_TIMEOUT_SECONDS)
    try:
        data = sock.recv(BANNER_MAX_BYTES)
    except OSError:  # includes TimeoutError: the service said nothing
        return None
    lines = data.decode("utf-8", errors="replace").strip().splitlines()
    if not lines:
        return None
    # untrusted bytes: drop control characters (e.g. terminal escape sequences) before they're printed
    return "".join(char for char in lines[0] if char.isprintable()).strip() or None
