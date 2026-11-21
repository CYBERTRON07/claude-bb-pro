import unittest
from scope_policy import allowed, check_enabled

POLICY = {
    "out_of_scope_domains": ["*.thirdparty.example"],
    "excluded_paths": ["/logout*"],
    "excluded_categories": ["denial_of_service"],
    "domains": {
        "app.example.test": {
            "enabled": True,
            "excluded_paths": ["/delete*"],
            "enabled_checks": ["headers", "cookies"],
            "excluded_categories": ["cookies"],
        },
        "api.example.test": {"enabled": False, "enabled_checks": ["headers"]},
    },
}

class ScopeTests(unittest.TestCase):
    def test_allowed_exact(self):
        self.assertTrue(allowed("https://app.example.test/", POLICY))
    def test_excluded_path(self):
        self.assertFalse(allowed("https://app.example.test/logout", POLICY))
    def test_domain_exclusion(self):
        self.assertFalse(allowed("https://foo.thirdparty.example/", POLICY))
    def test_unlisted_subdomain(self):
        self.assertFalse(allowed("https://foo.app.example.test/", POLICY))
    def test_disabled_host(self):
        self.assertFalse(allowed("https://api.example.test/", POLICY))
    def test_http_rejected(self):
        self.assertFalse(allowed("http://app.example.test/", POLICY))
    def test_ip_rejected(self):
        self.assertFalse(allowed("https://127.0.0.1/", POLICY))
    def test_category(self):
        self.assertFalse(check_enabled("app.example.test", "cookies", POLICY))
        self.assertTrue(check_enabled("app.example.test", "headers", POLICY))

if __name__ == "__main__":
    unittest.main()
