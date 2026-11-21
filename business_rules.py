"""Offline business-rule evaluator for sanitized, researcher-owned fixtures.

No network calls. Converts explicit expected vs observed results into evidence
that must be manually reviewed before filing a bug bounty report.
"""
import argparse
import json
from pathlib import Path

SUPPORTED_RULES = {"must_equal", "must_differ", "must_be_false", "must_be_true",
                   "maximum", "minimum", "monotonic_non_decrease"}


def check_rule(case):
    if not isinstance(case, dict) or set(case) != {"id", "rule", "observed", "expected"}:
        raise ValueError("Rule requires id, rule, observed, expected")
    kind = case["rule"]
    if kind not in SUPPORTED_RULES:
        raise ValueError("Unsupported business rule")
    actual = case["observed"]
    wanted = case["expected"]
    if kind == "must_equal":
        passed = type(actual) is type(wanted) and actual == wanted
    elif kind == "must_differ":
        passed = type(actual) is not type(wanted) or actual != wanted
    elif kind == "must_be_false":
        passed = actual is False
    elif kind == "must_be_true":
        passed = actual is True
    elif kind == "maximum":
        if type(actual) not in (int, float) or type(wanted) not in (int, float):
            raise ValueError("Maximum requires numeric operands")
        passed = actual <= wanted
    elif kind == "minimum":
        if type(actual) not in (int, float) or type(wanted) not in (int, float):
            raise ValueError("Minimum requires numeric operands")
        passed = actual >= wanted
    else:
        if not isinstance(actual, list) or not all(type(x) in (int, float) for x in actual):
            raise ValueError("Monotonic rule requires a numeric sequence")
        passed = all(a <= b for a, b in zip(actual, actual[1:]))
    return {"id": case["id"], "rule": kind, "passed": passed,
            "status": "consistent" if passed else "investigate",
            "warning": "Business rule mismatch is not automatically a vulnerability."}


def evaluate(spec):
    if not isinstance(spec, dict) or set(spec) - {"program", "rules"}:
        raise ValueError("Invalid specification")
    cases = spec.get("rules")
    if not isinstance(cases, list) or not 1 <= len(cases) <= 30:
        raise ValueError("Provide between 1 and 30 business rules")
    if len({c.get("id") for c in cases if isinstance(c, dict)}) != len(cases):
        raise ValueError("Rule identifiers must be unique")
    return {"program": spec.get("program", ""), "mode": "offline-only",
            "rules": [check_rule(c) for c in cases],
            "warning": "Use redacted fixture data. A mismatch needs manual authorization and impact review."}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--spec", required=True)
    p.add_argument("--output", default="reports/business-rules.json")
    args = p.parse_args()
    result = evaluate(json.loads(Path(args.spec).read_text(encoding="utf-8")))
    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"evaluated": len(result["rules"]), "output": str(destination)}))


if __name__ == "__main__":
    main()
