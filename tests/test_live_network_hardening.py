import unittest
from unittest.mock import patch, MagicMock

from read_only_policy import approved_readonly, canonical_path
from secure_transport import resolve_public_addresses, get_pinned_response, TransportDenied

POLICY = {
    "domains": {
        "allowed.example.test": {
            "enabled": True,
            "approved_readonly_paths": ["/", "/health", "/safe/data"],
            "excluded_paths": [],
            "enabled_checks": ["headers"]
        }
    },
    "out_of_scope_domains": [],
    "excluded_paths": ["/support*"],
    "excluded_categories": [],
}


class ReadOnlyGateTests(unittest.TestCase):
    def test_exact_path_allowed(self):
        self.assertTrue(approved_readonly("https://allowed.example.test/health", POLICY))

    def test_query_disallowed(self):
        self.assertFalse(approved_readonly("https://allowed.example.test/health?delete=1", POLICY))

    def test_mutation_method_disallowed(self):
        self.assertFalse(approved_readonly("https://allowed.example.test/health", POLICY, "POST"))

    def test_unknown_host_disallowed(self):
        self.assertFalse(approved_readonly("https://sub.allowed.example.test/health", POLICY))

    def test_unapproved_path_disallowed(self):
        self.assertFalse(approved_readonly("https://allowed.example.test/private", POLICY))

    def test_support_disallowed_even_if_approved(self):
        modified = {**POLICY, "domains": {
            "allowed.example.test": {**POLICY["domains"]["allowed.example.test"],
                                     "approved_readonly_paths": ["/support"]}}}
        self.assertFalse(approved_readonly("https://allowed.example.test/support", modified))

    def test_encoded_path_rejected(self):
        for path in ("/%2e%2e/health", "/safe%2fdata", "/safe//data", "/../health"):
            with self.subTest(path=path):
                self.assertFalse(approved_readonly("https://allowed.example.test" + path, POLICY))

    def test_no_implicit_roots(self):
        no_paths = {**POLICY, "domains": {
            "allowed.example.test": {"enabled": True}}}
        self.assertFalse(approved_readonly("https://allowed.example.test/", no_paths))

    def test_port_rejected(self):
        self.assertFalse(approved_readonly("https://allowed.example.test:8443/health", POLICY))


class PinnedTransportTests(unittest.TestCase):
    @patch("secure_transport.socket.getaddrinfo")
    def test_rejects_mixed_public_private_dns(self, mock_dns):
        mock_dns.return_value = [
            (None, None, None, None, ("93.184.216.34", 443)),
            (None, None, None, None, ("10.0.0.5", 443)),
        ]
        with self.assertRaises(TransportDenied):
            resolve_public_addresses("allowed.example.test")

    @patch("secure_transport.socket.getaddrinfo")
    def test_resolves_public_address(self, mock_dns):
        mock_dns.return_value = [(None, None, None, None, ("93.184.216.34", 443))]
        self.assertEqual(resolve_public_addresses("allowed.example.test"), ["93.184.216.34"])

    def test_refuses_post_before_network(self):
        with self.assertRaises(TransportDenied):
            get_pinned_response("https://allowed.example.test/", "POST")

    def test_refuses_non_tls(self):
        with self.assertRaises(TransportDenied):
            get_pinned_response("http://allowed.example.test/", "GET")

    @patch("secure_transport.resolve_public_addresses", return_value=["93.184.216.34"])
    @patch("secure_transport.urllib3.HTTPSConnectionPool")
    def test_pinned_connection_uses_verified_hostname(self, pool, resolve):
        conn = MagicMock()
        resp = MagicMock()
        resp.status = 200
        resp.headers.items.return_value = [("Content-Type", "application/json")]
        resp.read.return_value = b'{"ok":true}'
        conn.request.return_value = resp
        pool.return_value = conn
        result = get_pinned_response("https://allowed.example.test/health")
        self.assertEqual(result.status_code, 200)
        kwargs = pool.call_args.kwargs
        self.assertEqual(kwargs["host"], "93.184.216.34")
        self.assertEqual(kwargs["server_hostname"], "allowed.example.test")
        self.assertEqual(kwargs["assert_hostname"], "allowed.example.test")
        self.assertEqual(kwargs["cert_reqs"], "CERT_REQUIRED")
        self.assertFalse(conn.request.call_args.kwargs["redirect"])

    @patch("secure_transport.resolve_public_addresses", return_value=["93.184.216.34"])
    @patch("secure_transport.urllib3.HTTPSConnectionPool")
    def test_rejects_oversized_response(self, pool, resolve):
        conn = MagicMock()
        resp = MagicMock()
        resp.read.return_value = b"123456"
        conn.request.return_value = resp
        pool.return_value = conn
        with self.assertRaises(TransportDenied):
            get_pinned_response("https://allowed.example.test/", max_bytes=5)


if __name__ == "__main__":
    unittest.main()
