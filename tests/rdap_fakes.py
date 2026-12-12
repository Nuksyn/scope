"""A fake RDAP world for tests: IANA bootstrap lists plus a few registry records."""
import httpx

BOOTSTRAP = {
    "https://data.iana.org/rdap/dns.json": {"services": [
        [["com", "net", "org"], ["http://rdap.example-registry.test/v1", "https://rdap.example-registry.test/v1"]],
    ]},
    "https://data.iana.org/rdap/ipv4.json": {"services": [
        [["192.0.0.0/8"], ["https://rdap.big-rir.test/"]],
        [["192.0.2.0/24"], ["https://rdap.small-rir.test/"]],
    ]},
    "https://data.iana.org/rdap/ipv6.json": {"services": [
        [["2001:db8::/32"], ["https://rdap.small-rir.test/"]],
    ]},
}

EXAMPLE_COM = {
    "ldhName": "EXAMPLE.COM",
    "status": ["client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2030-08-13T04:00:00Z"},
    ],
    "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "B.IANA-SERVERS.NET"}],
    "entities": [{
        "roles": ["registrar"],
        "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar"]]],
        "entities": [{
            "roles": ["abuse"],
            "vcardArray": ["vcard", [["email", {}, "text", "abuse@registrar.test"]]],
        }],
    }],
}

TEST_NET = {
    "handle": "NET-192-0-2-0-1",
    "name": "TEST-NET-1",
    "startAddress": "192.0.2.0",
    "endAddress": "192.0.2.255",
    "country": "US",
    "entities": [
        {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Org"]]]},
        {"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@org.test"]]]},
    ],
}

RECORDS = {
    "https://rdap.example-registry.test/v1/domain/example.com": EXAMPLE_COM,
    "https://rdap.small-rir.test/ip/192.0.2.1": TEST_NET,
}


def transport(records: dict | None = None) -> httpx.MockTransport:
    """An httpx transport answering from BOOTSTRAP + records (a number = that HTTP status); anything else is a 404."""
    known = {**BOOTSTRAP, **(RECORDS if records is None else records)}

    def handler(request: httpx.Request) -> httpx.Response:
        body = known.get(str(request.url))
        if isinstance(body, int):
            return httpx.Response(body)
        return httpx.Response(200, json=body) if body is not None else httpx.Response(404)

    return httpx.MockTransport(handler)
