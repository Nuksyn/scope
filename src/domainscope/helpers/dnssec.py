"""The DNSSEC chain of trust from the root down to a domain's zone, checked link by link.

For each zone: its parent publishes a DS record (a hash of the zone's key), signed by the parent;
the zone publishes DNSKEYs, one must match that DS, and they must be signed by the zone itself.
The servers to ask come from DnsTracer, so every record is read from the zone's own nameservers.
"""
from dataclasses import dataclass
import warnings

with warnings.catch_warnings():
    # dnspython loads DSA support, which cryptography marks deprecated: noise on stderr, not our problem
    warnings.filterwarnings("ignore", message="DSA is deprecated")
    import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from domainscope.exceptions import DnsError
from domainscope.helpers.log import logged
from domainscope.helpers.trace import DnsTracer, QUERY_TIMEOUT

# The root's trust anchors (IANA root-anchors.xml): KSK-2017 and KSK-2024. Hardcoded on purpose:
# trust has to start somewhere that isn't fetched from the network being checked.
ROOT_ANCHORS = dns.rrset.from_text_list(".", 172800, "IN", "DS", [
    "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    "38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
])
SECURE, INSECURE, BOGUS = "secure", "insecure", "bogus"


@dataclass(frozen=True)
class ZoneSecurity:
    """One link of the chain."""
    zone: str
    status: str                       # secure / insecure (not signed: no DS at the parent) / bogus (broken)
    ds: tuple[str, ...] = ()          # the parent's DS records, as key tag + algorithm
    keys: tuple[str, ...] = ()        # the zone's DNSKEYs, e.g. "20326 KSK alg 8"
    problem: str | None = None        # why it's bogus


class DnssecChain:
    def __init__(self, tracer: DnsTracer | None = None):
        self._tracer = tracer or DnsTracer()

    def check(self, name: str) -> list[ZoneSecurity]:
        """Root first. Stops at the first zone that isn't secure (nothing below it can be)."""
        steps = self._tracer.trace(name, dns.rdatatype.SOA)
        links = []
        parent_keys = None
        for i, step in enumerate(steps):
            zone = dns.name.from_text(step.zone)
            if i == 0:
                ds = ROOT_ANCHORS
            else:
                ds, ds_sig = self._fetch(steps[i - 1].ip, zone, dns.rdatatype.DS)
                if ds is None:
                    links.append(ZoneSecurity(step.zone, INSECURE))
                    break
                problem = _signature_problem(ds, ds_sig, parent_keys, "DS")
                if problem:
                    links.append(ZoneSecurity(step.zone, BOGUS, _ds_text(ds), problem=f"{problem} (at the parent)"))
                    break
            keys, keys_sig = self._fetch(step.ip, zone, dns.rdatatype.DNSKEY)
            link = _check_keys(step.zone, ds, keys, keys_sig)
            links.append(link)
            if link.status != SECURE:
                break
            parent_keys = keys
        return links

    @staticmethod
    def _fetch(ip: str, zone: dns.name.Name, rdtype: dns.rdatatype.RdataType):
        """(rrset, its RRSIGs) straight from one nameserver; (None, None) when it has none."""
        query = dns.message.make_query(zone, rdtype, want_dnssec=True)
        query.flags &= ~dns.flags.RD
        try:
            response, _ = dns.query.udp_with_fallback(query, ip, timeout=QUERY_TIMEOUT)  # keys often need TCP
        except (dns.exception.DNSException, OSError) as e:
            raise logged(DnsError(f"{ip} didn't answer the {dns.rdatatype.to_text(rdtype)} query for {zone}: {e}"),
                         e) from e
        rrset = response.get_rrset(response.answer, zone, dns.rdataclass.IN, rdtype)
        sigs = response.get_rrset(response.answer, zone, dns.rdataclass.IN, dns.rdatatype.RRSIG, rdtype)
        return rrset, sigs


def _check_keys(zone: str, ds, keys, keys_sig) -> ZoneSecurity:
    """The zone's DNSKEYs must exist, match a DS from the parent and be signed by themselves."""
    ds_text = _ds_text(ds)
    if keys is None:
        return ZoneSecurity(zone, BOGUS, ds_text, problem="the parent has a DS record but the zone has no DNSKEY "
                                                          "(signing was turned off without removing the DS)")
    keys_text = tuple(f"{dns.dnssec.key_id(key)} {'KSK' if key.flags & 1 else 'ZSK'} alg {key.algorithm}"
                      for key in keys)  # flag bit 1 = Secure Entry Point: the key-signing key
    matched = any(dns.dnssec.make_ds(zone, key, record.digest_type) == record for key in keys for record in ds)
    if not matched:
        return ZoneSecurity(zone, BOGUS, ds_text, keys_text,
                            problem="no DNSKEY matches the parent's DS (key changed without updating the DS?)")
    problem = _signature_problem(keys, keys_sig, keys, "DNSKEY")
    status = BOGUS if problem else SECURE
    return ZoneSecurity(zone, status, ds_text, keys_text, problem=problem)


def _signature_problem(rrset, sigs, keys, what: str) -> str | None:
    """None when a valid, unexpired signature by `keys` covers the rrset."""
    if sigs is None:
        return f"the {what} records are not signed"
    try:
        dns.dnssec.validate(rrset, sigs, {keys.name: keys})
    except dns.dnssec.ValidationFailure as e:
        return f"the {what} signature doesn't validate ({e})"
    return None


def _ds_text(ds) -> tuple[str, ...]:
    return tuple(f"{record.key_tag} alg {record.algorithm}" for record in ds)
