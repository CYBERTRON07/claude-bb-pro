import base64
import unittest

from api_assertions import check_case_shape, evaluate as evaluate_api, run, run_fixture
from business_rules import evaluate as evaluate_business
from proof_validator import validate_proof

DUMMY = "https://app.example.test/record"


def case(identifier, body, status=200, expected=None):
    import json
    return {"id": identifier, "url": DUMMY, "method": "GET",
            "expect": expected or {"status": 200, "json_fields": {"$.owner": "account-a"}},
            "fixture": {"status": status, "body_b64": base64.b64encode(json.dumps(body).encode()).decode()}}


class ModulesTests(unittest.TestCase):
    def test_api_offline_pass(self):
        self.assertEqual(run_fixture(case("ok", {"owner": "account-a"}))["result"], "passed")

    def test_api_offline_mismatch(self):
        self.assertEqual(run_fixture(case("bad", {"owner": "account-b"}))["result"], "needs_review")

    def test_api_rejects_mutations(self):
        value = case("post", {})
        value["method"] = "POST"
        with self.assertRaises(ValueError):
            check_case_shape(value)

    def test_no_unapproved_live_run(self):
        spec = {"cases": [case("probe", {"owner": "account-a"})]}
        with self.assertRaises(ValueError):
            run(spec, "program_policy.json", live=True, authorized=False)

    def test_business_rule_mismatch(self):
        report = evaluate_business({"rules": [
            {"id": "price", "rule": "must_equal", "observed": 40, "expected": 50}
        ]})
        self.assertEqual(report["rules"][0]["status"], "investigate")

    def test_business_must_be_false(self):
        report = evaluate_business({"rules": [
            {"id": "access", "rule": "must_be_false", "observed": False, "expected": False}
        ]})
        self.assertTrue(report["rules"][0]["passed"])

    def test_offline_proof(self):
        report = validate_proof({
            "title": "Controlled fixture check",
            "baseline": case("baseline", {"owner": "account-a"}),
            "candidate": case("candidate", {"owner": "account-b"}),
            "rule_spec": {"rules": [{"id": "ownership", "rule": "must_be_false",
                                    "observed": True, "expected": False}]}
        })
        self.assertGreater(report["candidate_anomalies"], 0)
        self.assertEqual(report["reportable"], "requires-human-verification")

    def test_live_disallowed_domain_even_when_authorized(self):
        spec = {"cases": [case("probe", {"owner": "account-a"})]}
        with self.assertRaises(ValueError):
            run(spec, "program_policy.json", live=True, authorized=True, token="example")

if __name__ == "__main__":
    unittest.main()
