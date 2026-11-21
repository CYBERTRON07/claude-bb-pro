import json
import unittest
from pathlib import Path
from scope_policy import allowed

class CommittedPolicyTests(unittest.TestCase):
    def test_policy_is_valid_json(self):
        policy = json.loads(Path("program_policy.json").read_text())
        self.assertIsInstance(policy["domains"], dict)

    def test_disabled_policy_cannot_scan_example(self):
        policy = json.loads(Path("program_policy.json").read_text())
        self.assertFalse(allowed("https://app.example.test/", policy))

if __name__ == "__main__":
    unittest.main()
