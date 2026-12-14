from domainscope.checks.dns import DnsResult
from domainscope.helpers.printer import Printer, Status
from domainscope.render.findings import render_findings


def render_dns(result: DnsResult, printer: Printer,
               verbosity: int = 0, show_findings: bool = True) -> None:
    """Print a DnsResult: findings first, then one row per record value."""
    render_findings(printer, result.findings, show_findings)
    if result.trace:
        _render_trace(result, printer, verbosity)
        return
    if result.propagation:
        _render_propagation(result, printer)
        return
    if result.error is not None:
        return  # e.g. NXDOMAIN: the finding already explains it, there are no records
    if result.records or result.failed or not result.dnssec:  # --dnssec alone has no records to show
        _render_records(result, printer, verbosity)
    if result.dnssec:
        _render_dnssec(result, printer, verbosity)


def _render_records(result: DnsResult, printer: Printer, verbosity: int) -> None:
    """One row per record value; failed types get [x]."""
    with printer.section("DNS Records"):
        if result.resolver:
            printer.line("Resolver", result.resolver, status=Status.INFO)
        for record_set in result.records:
            ttl = f"  (TTL {record_set.ttl}s)" if verbosity >= 1 else ""
            for value in record_set.values:
                printer.line(record_set.rtype, value + ttl)
        for rtype, error in result.failed.items():
            printer.line(rtype, str(error), status=Status.FAIL)
        if not result.records and not result.failed:
            printer.line("Records", "none found", status=Status.ABSENT)


def _render_trace(result: DnsResult, printer: Printer, verbosity: int) -> None:
    """One row per server asked (zone :: server, time, what it said); -v lists each referral's nameservers."""
    with printer.section("DNS Trace"):
        for step in result.trace:
            asked = f"{step.server} ({step.ip}), {step.rtt_ms} ms"
            if step.referral:
                printer.line(step.zone, f"{asked} -> {step.referral} ({len(step.nameservers)} nameservers)")
                if verbosity >= 1:
                    for nameserver in step.nameservers:
                        printer.line("", nameserver)
            elif step.answer:
                printer.line(step.zone, f"{asked}: answer", status=Status.OK)
                for record in step.answer:
                    rtype, _, value = record.partition(" ")
                    printer.line(rtype, value)
            else:
                no_records = "NOERROR, no such record" if step.rcode == "NOERROR" else step.rcode
                printer.line(step.zone, f"{asked}: {no_records}", status=Status.ABSENT)


def _render_propagation(result: DnsResult, printer: Printer) -> None:
    """One section per record type, one row per resolver; answers that differ from the most common one get [!]."""
    for rtype in dict.fromkeys(answer.rtype for answer in result.propagation):  # types in query order
        answers = [answer for answer in result.propagation if answer.rtype == rtype]
        summaries = [answer.summary for answer in answers if answer.error is None]
        usual = max(summaries, key=summaries.count) if summaries else None
        with printer.section(f"Propagation: {rtype}"):
            for answer in answers:
                if answer.error is not None:
                    printer.line(answer.resolver, answer.error, status=Status.FAIL)
                else:
                    printer.line(answer.resolver, answer.summary,
                                 status=Status.OK if answer.summary == usual else Status.WARN)


DNSSEC_STATUS = {"secure": Status.OK, "insecure": Status.ABSENT, "bogus": Status.FAIL}


def _render_dnssec(result: DnsResult, printer: Printer, verbosity: int) -> None:
    """The chain as an indented tree, root first; -v shows the DS and DNSKEY records of each zone."""
    with printer.section("DNSSEC Chain"):
        for depth, link in enumerate(result.dnssec):
            branch = "  " * depth + ("└─ " if depth else "")
            value = link.status if link.problem is None else f"{link.status}: {link.problem}"
            printer.line(branch + link.zone, value, status=DNSSEC_STATUS[link.status])
            if verbosity >= 1:
                indent = "  " * (depth + 1)
                for ds in link.ds:
                    printer.line(indent + "DS", ds)
                for key in link.keys:
                    printer.line(indent + "DNSKEY", key)
