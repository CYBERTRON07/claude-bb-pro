import unittest
from scan_preflight import preflight

POLICY = {
    "out_of_scope_domains": [],
    "excluded_paths": [],
    "domains": {
        "api.planethoster.net": {
            "enabled": True, "approved_readonly_paths": ["/reseller-api/status"],
            "excluded_paths": [],
            "enabled_checks": ["headers"]
        },
        "safe.example.test": {
            "enabled": True, "approved_readonly_paths": ["/health"],
            "excluded_paths": [],
            "enabled_checks": ["headers"]
        }
    }
}

ENV = {"SCAN_APPROVAL_READY": "true", "LIVE_SCAN_RELEASE_APPROVED": "true",
       "PROGRAM_RULES_REVIEWED": "true", "AUTHORIZED_RUNNER": "true"}


class PreflightTests(unittest.TestCase):
    def test_release_flag_required(self):
        bad = {**ENV, "LIVE_SCAN_RELEASE_APPROVED": "false"}
        with self.assertRaises(ValueError):
            preflight("https://safe.example.test/health", POLICY, bad)

    def test_missing_protected_environment_is_denied(self):
        bad = {**ENV}
        bad.pop("SCAN_APPROVAL_READY")
        with self.assertRaises(ValueError):
            preflight("https://safe.example.test/health", POLICY, bad)

    def test_exact_readonly_target_passes_with_approval(self):
        result = preflight("https://safe.example.test/health", POLICY, ENV)
        self.assertTrue(result["approved"])

    def test_unapproved_path_denied(self):
        with self.assertRaises(ValueError):
            preflight("https://safe.example.test/health?x=1", POLICY, ENV)

    def test_planethoster_api_requires_whitelist_flag(self):
        with self.assertRaises(ValueError):
            preflight("https://api.planethoster.net/reseller-api/status", POLICY, ENV)

    def test_planethoster_api_requires_matching_static_ip(self):
        bad = {**ENV, "API_IP_WHITELIST_APPROVED": "true",
               "APPROVED_EGRESS_IP": "93.184.216.34",
               "CURRENT_EGRESS_IP": "1.1.1.1"}
        with self.assertRaises(ValueError):
            preflight("https://api.planethoster.net/reseller-api/status", POLICY, bad)

    def test_planethoster_api_requires_public_egress(self):
        bad = {**ENV, "API_IP_WHITELIST_APPROVED": "true",
               "APPROVED_EGRESS_IP": "10.0.0.1",
               "CURRENT_EGRESS_IP": "10.0.0.1"}
        with self.assertRaises(ValueError):
            preflight("https://api.planethoster.net/reseller-api/status", POLICY, bad)

    def test_planethoster_api_gate_matches_approved_address(self):
        good = {**ENV, "API_IP_WHITELIST_APPROVED": "true",
                "APPROVED_EGRESS_IP": "93.184.216.34",
                "CURRENT_EGRESS_IP": "93.184.216.34"}
        result = preflight("https://api.planethoster.net/reseller-api/status", POLICY, good)
        self.assertTrue(result["api_whitelist_gate"])


if __name__ == "__main__":
    unittest.main()
