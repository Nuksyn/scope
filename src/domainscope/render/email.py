from domainscope.checks.email import EmailResult, SPF_LOOKUP_LIMIT
from domainscope.helpers.dnsbl import ListingStatus
from domainscope.helpers.printer import Printer, Status
from domainscope.render.findings import render_findings

CONFIDENCE_STATUS = {"confirmed": Status.OK, "consistent": Status.OK, "name only": Status.INFO}


def render_email(result: EmailResult, printer: Printer,
                 verbosity: int = 0, show_findings: bool = True) -> None:
    """Print an EmailResult: findings, then MX, SPF, DMARC, DKIM and blocklists."""
    render_findings(printer, result.findings, show_findings)
    if result.error is not None:
        return
    _mx(result, printer)
    _spf(result, printer, verbosity)
    _dmarc(result, printer, verbosity)
    _dkim(result, printer, verbosity)
    _blocklists(result, printer, verbosity)


def _mx(result: EmailResult, printer: Printer) -> None:
    with printer.section("Mail Servers"):
        for preference, host in result.mx:
            printer.line("MX", f"{preference} {host or '. (null MX: accepts no mail)'}")
        if not result.mx:
            printer.line("MX", "none", status=Status.ABSENT)


def _spf(result: EmailResult, printer: Printer, verbosity: int) -> None:
    with printer.section("SPF"):
        spf = result.spf
        if spf is None:
            printer.line("Record", "none (or broken, see findings)", status=Status.ABSENT)
            return
        printer.line("Record", spf.record)
        printer.line("Lookups", f"{spf.lookups} of {SPF_LOOKUP_LIMIT}",
                     status=Status.from_bool(spf.lookups <= SPF_LOOKUP_LIMIT))
        for include in spf.broken_includes:
            printer.line("Broken include", include, status=Status.FAIL)
        if verbosity >= 1:
            for include in spf.includes:
                printer.line("Include", include)


def _dmarc(result: EmailResult, printer: Printer, verbosity: int) -> None:
    with printer.section("DMARC"):
        dmarc = result.dmarc
        if dmarc is None:
            printer.line("Record", "none (or broken, see findings)", status=Status.ABSENT)
            return
        policy = dmarc.tags.get("p", "missing")
        printer.line("Policy", policy, status=Status.OK if policy in ("quarantine", "reject") else Status.WARN)
        if "rua" in dmarc.tags:
            printer.line("Reports to", dmarc.tags["rua"])
        if verbosity >= 1:
            printer.line("Record", dmarc.record)


def _dkim(result: EmailResult, printer: Printer, verbosity: int) -> None:
    with printer.section("DKIM"):
        for key in result.dkim:
            text = f"{key.provider} ({key.confidence})" + (", revoked" if key.revoked else "")
            if verbosity >= 1 and key.cname:
                text += f" -> {key.cname}"
            printer.line(key.selector, text, status=Status.WARN if key.revoked else CONFIDENCE_STATUS[key.confidence])
        if result.dkim_wildcard:
            printer.line("*", f"wildcard: {result.dkim_wildcard}")
        if not result.dkim:
            printer.line("Keys", f"none at the {result.selectors_tried} known selectors", status=Status.ABSENT)


def _blocklists(result: EmailResult, printer: Printer, verbosity: int) -> None:
    if not result.blocklists:
        return
    with printer.section("Blocklists"):
        ips = sorted({listing.ip for listing in result.blocklists})
        listed = [listing for listing in result.blocklists if listing.status is ListingStatus.LISTED]
        lists = len(result.blocklists) // len(ips)
        printer.line("Checked", f"{len(ips)} MX IP(s) on {lists} lists: {len(listed)} listing(s)",
                     status=Status.from_bool(not listed))
        for listing in result.blocklists:
            if listing.status is ListingStatus.LISTED:
                reason = f": {listing.reason}" if listing.reason else ""
                printer.line(listing.blocklist.name, f"{listing.ip} listed{reason}", status=Status.FAIL)
            elif listing.status is ListingStatus.ERROR:
                printer.line(listing.blocklist.name, f"{listing.ip} not checked: {listing.error}", status=Status.WARN)
            elif listing.status is ListingStatus.NOT_LISTED and verbosity >= 1:
                printer.line(listing.blocklist.name, f"{listing.ip} not listed", status=Status.OK)
