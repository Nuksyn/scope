from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
import socket

from domainscope.exceptions import PortError, PortLookupError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.log import logged
from domainscope.helpers.target import Target

CONNECT_TIMEOUT_SECONDS = 5.0
BANNER_TIMEOUT_SECONDS = 1.5   # services that greet first (SSH, FTP, SMTP, POP3, IMAP) do so at once
BANNER_MAX_BYTES = 200
MAX_WORKERS = 20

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
    ip: str | None = None
    ports: tuple[PortStatus, ...] = ()
    findings: list[Finding] = field(default_factory=list)
    error: PortError | None = None


class PortCheck:
    """Tries a TCP connection to each port (in parallel) and reads a banner from open ones."""

    def __init__(self, target: Target | str, ports: tuple[int, ...]):
        self.target = Target.parse(target) if isinstance(target, str) else target
        self.ports = tuple(dict.fromkeys(ports))  # drop repeats, keep the given order

    def run(self) -> PortResult:
        result = PortResult(self.target)
        try:
            result.ip = self._resolve()
        except PortError as e:
            result.error = e
            result.findings.append(Finding(Severity.WARNING, "PORT_LOOKUP_FAILED",
                                           f"Can't test any port: {e}"))
            return result
        with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(self.ports))) as pool:
            # map() hands results back in the order of the ports, whichever finishes first
            result.ports = tuple(pool.map(lambda port: _probe(result.ip, port), self.ports))
        return result

    def _resolve(self) -> str:
        """One address, so every port is tested on the same IP: IPv4 when the host has one
        (predictable across machines), otherwise its first IPv6 address."""
        host = self.target.host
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
