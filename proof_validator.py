"""Automated exploit proof checks against explicitly supplied offline fixtures only."""
import argparse
import json
from pathlib import Path
from api_assertions import check_case_shape, run_fixture
from business_rules import evaluate


def validate_proof(proof):
    if not isinstance(proof, dict) or set(proof) != {"title", "baseline", "candidate", "rule_spec"}:
        raise ValueError("Proof needs title, baseline, candidate, rule_spec")
    if not isinstance(proof["title"], str) or len(proof["title"]) > 200:
        raise ValueError("Invalid title")
    baseline = proof["baseline"]
    candidate = proof["candidate"]
    for case in (baseline, candidate):
        check_case_shape(case)
        if "fixture" not in case:
            raise ValueError("Proof cases must be offline fixtures")
    before = run_fixture(baseline)
    after = run_fixture(candidate)
    logic = evaluate(proof["rule_spec"])
    return {"title": proof["title"], "mode": "offline-proof-validation",
            "baseline": before, "candidate": after, "business_rules": logic["rules"],
            "candidate_anomalies": sum(not assertion["passed"]
                                       for assertion in after["assertions"]) +
                                   sum(not rule["passed"] for rule in logic["rules"]),
            "reportable": "requires-human-verification",
            "warning": "This tool never executes exploits. Tests are run only on provided local fixture bytes."}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--proof", required=True)
    p.add_argument("--output", default="reports/proof.json")
    args = p.parse_args()
    result = validate_proof(json.loads(Path(args.proof).read_text(encoding="utf-8")))
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"anomalies": result["candidate_anomalies"], "output": str(out)}))


if __name__ == "__main__":
    main()
