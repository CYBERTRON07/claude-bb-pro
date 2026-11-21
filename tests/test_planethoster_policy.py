import json
import unittest
from pathlib import Path
from scope_policy import allowed

class PlanetHosterDraftTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = json.loads(Path("programs/planethoster.draft.json").read_text(encoding="utf-8"))

    def test_exact_five_targets_only(self):
        self.assertEqual(set(self.policy["domains"]), {
            "my.planethoster.com",
            "api.planethoster.net",
            "world.planethoster.net",
            "mg.n0c.com",
            "www.planethoster.com",
        })

    def test_no_target_is_active(self):
        self.assertTrue(all(not x["enabled"] for x in self.policy["domains"].values()))

    def test_all_requests_denied_while_draft(self):
        for host in self.policy["domains"]:
            self.assertFalse(allowed(f"https://{host}/", self.policy))

    def test_unknown_subdomains_denied(self):
        for host in ("dev.planethoster.com", "foo.api.planethoster.net", "foo.n0c.com"):
            self.assertFalse(allowed(f"https://{host}/", self.policy))

    def test_api_whitelist_gate_is_not_satisfied(self):
        auth = self.policy["authorization_requirements"]
        self.assertTrue(auth["api_testing_requires_approved_ip_whitelist"])
        self.assertFalse(auth["api_source_ip_whitelisted"])

    def test_support_and_payment_paths_excluded(self):
        excluded = self.policy["excluded_paths"]
        self.assertIn("/support*", excluded)
        self.assertIn("/payment*", excluded)

if __name__ == "__main__":
    unittest.main()
