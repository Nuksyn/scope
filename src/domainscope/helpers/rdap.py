from ipaddress import ip_network, IPv4Address, IPv6Address
import logging

import httpx

from domainscope.exceptions import WhoisError, WhoisNotFoundError, WhoisTimeoutError, RdapUnsupportedError

# IANA's official lists of which RDAP server answers for which TLD / IP range.
BOOTSTRAP_URL = "https://data.iana.org/rdap/{kind}.json"

logger = logging.getLogger(__name__)


class RdapClient:
    """Finds the right RDAP server via IANA's bootstrap lists and fetches RDAP records (JSON)."""

    def __init__(self, http: httpx.Client):
        self._http = http
        self._bootstrap = {}  # kind -> services, fetched at most once per run (not a cache across runs)

    def domain(self, name: str) -> tuple[str, dict]:
        """Return (url, record) for a domain. Raises WhoisNotFoundError on 404."""
        labels = name.split(".")
        suffixes = [".".join(labels[i:]) for i in range(len(labels))]  # longest first: a.b.uk, b.uk, uk
        for keys, base in self._services("dns"):
            if any(suffix in keys for suffix in suffixes):
                return self._get(f"{base}domain/{name}")
        raise RdapUnsupportedError(f"no RDAP server for .{labels[-1]}")

    def ip(self, ip: IPv4Address | IPv6Address) -> tuple[str, dict]:
        """Return (url, record) for the network an IP belongs to."""
        kind = "ipv4" if ip.version == 4 else "ipv6"
        matches = []  # (prefix length, base url) of every range containing the IP
        for prefixes, base in self._services(kind):
            for prefix in prefixes:
                network = ip_network(prefix)
                if ip in network:
                    matches.append((network.prefixlen, base))
        if not matches:
            raise RdapUnsupportedError(f"no RDAP server for {ip}")
        _, base = max(matches)  # longest prefix = most specific range wins
        return self._get(f"{base}ip/{ip}")

    def _services(self, kind: str) -> list[tuple[list[str], str]]:
        """[(keys, base_url), ...] from the IANA list; keys are TLDs or IP prefixes."""
        if kind not in self._bootstrap:
            _, data = self._get(BOOTSTRAP_URL.format(kind=kind))
            self._bootstrap[kind] = [(keys, _pick_url(urls)) for keys, urls in data["services"]]
        return self._bootstrap[kind]

    def _get(self, url: str) -> tuple[str, dict]:
        """GET a JSON document, turning every httpx/JSON failure into a WhoisError."""
        try:
            response = self._http.get(url, follow_redirects=True)  # registries may redirect to the registrar
            if response.status_code == 404:
                raise WhoisNotFoundError(f"not found: {url}")
            response.raise_for_status()
            return str(response.url), response.json()
        except WhoisNotFoundError:
            raise  # an answer, not a failure: don't log it
        except httpx.TimeoutException as e:
            raise _logged(WhoisTimeoutError(f"timed out: {url}"), e) from e
        except (httpx.HTTPError, ValueError) as e:  # ValueError: the body wasn't JSON
            raise _logged(WhoisError(f"RDAP request failed: {url}: {e}"), e) from e


def _logged(error: WhoisError, cause: Exception) -> WhoisError:
    """Log an error with the original traceback, then hand it back to be raised."""
    logger.error("%s", error, exc_info=cause)
    return error

def _pick_url(urls: list[str]) -> str:
    """Prefer the https URL; make sure it ends in / so paths can be appended."""
    url = next((u for u in urls if u.startswith("https://")), urls[0])
    return url if url.endswith("/") else url + "/"


def find_entity(record: dict, role: str) -> dict | None:
    """First entity with this role, searching nested entities too (abuse sits inside the registrar)."""
    for entity in record.get("entities", []):
        if role in entity.get("roles", []):
            return entity
        nested = find_entity(entity, role)
        if nested:
            return nested
    return None


def vcard(entity: dict | None, field: str) -> str | None:
    """One field ('fn' = name, 'email', ...) from an entity's jCard:
    ["vcard", [["fn", {}, "text", "Example Inc."], ...]]."""
    if not entity:
        return None
    for name, _params, _type, value, *_ in entity.get("vcardArray", ["vcard", []])[1]:
        if name == field:
            return value if isinstance(value, str) else None
    return None
