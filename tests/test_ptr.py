import unittest
from types import SimpleNamespace
from unittest.mock import patch

import dns.resolver
import dns.rrset

from domainscope.checks.ptr import PtrCheck
from domainscope.exceptions import InvalidIpError, DnsTimeoutError
from domainscope.helpers.findings import Severity

REVERSE_V4 = "1.2.0.192.in-addr.arpa."


def ptr_answer(name, *values):
    """A fake resolver answer holding PTR records for name."""
    return SimpleNamespace(rrset=dns.rrset.from_text_list(name, 300, "IN", "PTR", list(values)))


@patch("dns.resolver.Resolver")  # on the class: every test method gets mock_resolver
class TestPtrCheck(unittest.TestCase):

    def test_ipv4_queries_the_in_addr_arpa_name(self, mock_resolver):
        resolve = mock_resolver.return_value.resolve
        resolve.return_value = ptr_answer(REVERSE_V4, "host.example.net.")
        result = PtrCheck("192.0.2.1").run()

        self.assertEqual(str(resolve.call_args.args[0]), REVERSE_V4)
        self.assertEqual(result.names, ("host.example.net.",))
        self.assertEqual(result.findings, [])
        self.assertIsNone(result.error)

    def test_ipv6_queries_the_ip6_arpa_name(self, mock_resolver):
        resolve = mock_resolver.return_value.resolve
        resolve.return_value = ptr_answer("x.ip6.arpa.", "host.example.net.")
        PtrCheck("2001:db8::1").run()

        reverse_name = str(resolve.call_args.args[0])
        self.assertTrue(reverse_name.startswith("1.0.0.0."))  # nibbles, last one first
        self.assertTrue(reverse_name.endswith(".8.b.d.0.1.0.0.2.ip6.arpa."))

    def test_no_ptr_is_an_info_finding_not_an_error(self, mock_resolver):
        for missing in (dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()):
            with self.subTest(missing=type(missing).__name__):
                mock_resolver.return_value.resolve.side_effect = missing
                result = PtrCheck("192.0.2.1").run()

                self.assertEqual(result.names, ())
                self.assertIsNone(result.error)
                self.assertEqual([f.code for f in result.findings], ["PTR_MISSING"])
                self.assertEqual(result.findings[0].severity, Severity.INFO)

    def test_timeout_sets_error_and_warning(self, mock_resolver):
        mock_resolver.return_value.resolve.side_effect = dns.resolver.LifetimeTimeout(
            timeout=5.0, errors={})
        result = PtrCheck("192.0.2.1").run()

        self.assertIsInstance(result.error, DnsTimeoutError)
        self.assertEqual([f.code for f in result.findings], ["PTR_LOOKUP_FAILED"])
        self.assertEqual(result.findings[0].severity, Severity.WARNING)

    def test_domain_is_rejected(self, mock_resolver):
        with self.assertRaises(InvalidIpError):
            PtrCheck("example.com")
        mock_resolver.return_value.resolve.assert_not_called()
