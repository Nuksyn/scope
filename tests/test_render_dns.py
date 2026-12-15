from domainscope.checks.dns import DnsResult, RecordSet, ResolverAnswer
from domainscope.exceptions import DnsNxDomainError, DnsTimeoutError
from domainscope.helpers.findings import Finding, Severity
from domainscope.helpers.printer import Printer, HEADER_LEAD
from domainscope.helpers.dnssec import ZoneSecurity
from domainscope.helpers.target import DomainTarget
from domainscope.helpers.trace import TraceStep
from domainscope.render.dns import render_dns

TARGET = DomainTarget("example.com")
A_RECORDS = RecordSet("A", 300, ("192.0.2.1", "192.0.2.2"))
MX_RECORDS = RecordSet("MX", 3600, ("10 mail.example.com.",))
TIMEOUT_FINDING = Finding(Severity.WARNING, "DNS_LOOKUP_FAILED", "Some lookups failed")


def render(capsys, result, **options):
    """Render a result and return the printed lines, without Rich's trailing padding."""
    render_dns(result, Printer(), **options)
    return capsys.readouterr().out.splitlines()


def test_one_row_per_value(capsys):
    lines = render(capsys, DnsResult(TARGET, records=[A_RECORDS, MX_RECORDS]))

    assert lines[0].startswith(HEADER_LEAD + "DNS Records")
    assert lines[1:4] == [
        " A  :: 192.0.2.1",
        " A  :: 192.0.2.2",
        " MX :: 10 mail.example.com.",
    ]


def test_ttl_only_with_verbose(capsys):
    lines = render(capsys, DnsResult(TARGET, records=[MX_RECORDS]), verbosity=1)
    assert lines[1] == " MX :: 10 mail.example.com.  (TTL 3600s)"


def test_failed_type_gets_fail_marker_after_findings(capsys):
    result = DnsResult(TARGET, records=[A_RECORDS],
                       failed={"MX": DnsTimeoutError("no resolver answered")},
                       findings=[TIMEOUT_FINDING])
    lines = render(capsys, result)

    assert lines[0].startswith(HEADER_LEAD + "Findings")
    assert lines[1] == "[!] DNS_LOOKUP_FAILED :: Some lookups failed"
    assert "[x] MX :: no resolver answered" in lines


def test_no_findings_flag_hides_findings(capsys):
    result = DnsResult(TARGET, records=[A_RECORDS], findings=[TIMEOUT_FINDING])
    lines = render(capsys, result, show_findings=False)

    assert not any("Findings" in line for line in lines)
    assert lines[0].startswith(HEADER_LEAD + "DNS Records")


def test_nxdomain_prints_only_findings(capsys):
    finding = Finding(Severity.CRITICAL, "DNS_NXDOMAIN", "does not exist")
    result = DnsResult(TARGET, error=DnsNxDomainError("NXDOMAIN"), findings=[finding])
    lines = render(capsys, result)

    assert lines[1] == "[x] DNS_NXDOMAIN :: does not exist"
    assert not any("DNS Records" in line for line in lines)


def test_no_records_at_all(capsys):
    lines = render(capsys, DnsResult(TARGET))
    assert lines[1] == "[-] Records :: none found"


TRACE = (
    TraceStep(".", "a.root.test.", "192.0.2.1", 20, "NOERROR", referral="com.", nameservers=("a.gtld.test.",)),
    TraceStep("com.", "a.gtld.test.", "192.0.2.10", 30, "NOERROR", answer=("A 192.0.2.80",)),
)


def test_trace_one_row_per_server(capsys):
    lines = render(capsys, DnsResult(TARGET, trace=TRACE))
    assert lines[0].startswith(HEADER_LEAD + "DNS Trace")
    assert "    .    :: a.root.test. (192.0.2.1), 20 ms -> com. (1 nameservers)" in lines
    assert "[+] com. :: a.gtld.test. (192.0.2.10), 30 ms: answer" in lines
    assert "    A    :: 192.0.2.80" in lines
    assert not any("a.gtld.test." == line.split(":: ")[-1] for line in lines)  # nameserver list only with -v


def test_trace_verbose_lists_nameservers_and_no_record(capsys):
    no_record = TraceStep("com.", "a.gtld.test.", "192.0.2.10", 30, "NOERROR")
    lines = render(capsys, DnsResult(TARGET, trace=(TRACE[0], no_record)), verbosity=1)
    assert "         :: a.gtld.test." in lines
    assert "[-] com. :: a.gtld.test. (192.0.2.10), 30 ms: NOERROR, no such record" in lines


def test_propagation_marks_the_odd_one_out(capsys):
    answers = (ResolverAnswer("Local", "A", ("192.0.2.2",)), ResolverAnswer("Google", "A", ("192.0.2.2",)),
               ResolverAnswer("Quad9", "A", ("192.0.2.1",)), ResolverAnswer("OpenDNS", "A", error="timed out"))
    lines = render(capsys, DnsResult(TARGET, propagation=answers))
    assert lines[0].startswith(HEADER_LEAD + "Propagation: A")
    assert "[+] Local   :: 192.0.2.2" in lines
    assert "[!] Quad9   :: 192.0.2.1" in lines
    assert "[x] OpenDNS :: timed out" in lines


def test_records_and_dnssec_together(capsys):
    chain = (ZoneSecurity(".", "secure"),)
    lines = render(capsys, DnsResult(TARGET, records=[A_RECORDS], dnssec=chain))
    assert lines[0].startswith(HEADER_LEAD + "DNS Records")
    assert any(line.startswith(HEADER_LEAD + "DNSSEC Chain") for line in lines)


def test_dnssec_chain_as_a_tree(capsys):
    chain = (ZoneSecurity(".", "secure", ("20326 alg 8",), ("20326 KSK alg 8",)),
             ZoneSecurity("com.", "bogus", ("1 alg 13",), problem="no DNSKEY matches the parent's DS"))
    lines = render(capsys, DnsResult(TARGET, dnssec=chain))
    assert lines[0].startswith(HEADER_LEAD + "DNSSEC Chain")
    assert "[+] .         :: secure" in lines
    assert "[x]   └─ com. :: bogus: no DNSKEY matches the parent's DS" in lines
    assert not any("DNSKEY ::" in line for line in lines)  # records only with -v
    assert "      DNSKEY  :: 20326 KSK alg 8" in render(capsys, DnsResult(TARGET, dnssec=chain), verbosity=1)
