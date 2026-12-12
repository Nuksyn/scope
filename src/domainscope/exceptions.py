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
