class DomainScopeError(Exception):
    """General error for DomainScope"""


class InvalidTargetError(DomainScopeError):
    """Incorrect target"""


class InvalidDomainError(InvalidTargetError):
    """Invalid domain"""


class InvalidIpError(InvalidTargetError):
    """An IP address was expected."""


class DnsError(DomainScopeError):
    """A DNS lookup failed."""


class DnsNxDomainError(DnsError):
    """The resolver answered NXDOMAIN: the name does not exist in DNS."""


class DnsTimeoutError(DnsError):
    """No resolver answered in time."""


class DnsNoNameserversError(DnsError):
    """Every resolver failed to answer (e.g. SERVFAIL, refused)."""


class InvalidRecordTypeError(DomainScopeError):
    """The requested DNS record type does not exist (e.g. 'AAAAA')."""


class ConfigError(DomainScopeError):
    """The config file can't be read: bad TOML, an unknown setting or a wrong value type."""


class WhoisError(DomainScopeError):
    """A registration lookup (RDAP or WHOIS) failed."""


class WhoisNotFoundError(WhoisError):
    """The registry has no record of this name (for a domain: not registered)."""


class WhoisRejectedError(WhoisError):
    """The RDAP server refused the name (400), e.g. .org for a name below a registered domain."""


class WhoisTimeoutError(WhoisError):
    """The RDAP or WHOIS server didn't answer in time."""


class RdapUnsupportedError(WhoisError):
    """No RDAP server is listed for this TLD or IP range (classic WHOIS may still work)."""


class SslError(DomainScopeError):
    """A TLS connection or handshake failed (before any certificate could be read)."""


class SslConnectError(SslError):
    """The TCP connection failed: refused, unreachable or the name doesn't resolve."""


class SslTimeoutError(SslError):
    """The server didn't answer in time."""


class SslHandshakeError(SslError):
    """The TCP connection worked but the TLS handshake didn't (e.g. no TLS on that port)."""


class HttpError(DomainScopeError):
    """An HTTP request failed before any response (connection, TLS, protocol)."""


class HttpTimeoutError(HttpError):
    """The web server didn't answer in time."""


class PortError(DomainScopeError):
    """A port check couldn't start (closed or filtered ports are results, not errors)."""


class PortLookupError(PortError):
    """The host name didn't resolve to an IP address."""


class ConnectError(DomainScopeError):
    """`scope connect` couldn't open the session (refused, timed out, TLS failed)."""


class BrowserError(DomainScopeError):
    """`scope open` found no browser, couldn't start it, or couldn't delete its temporary profile."""
