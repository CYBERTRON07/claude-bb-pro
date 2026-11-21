"""Read-only authenticated API assessment and offline business-logic proof checks.

Live mode requires explicit authorization plus exact URL allowlisting.
No mutation, cross-account probing, payment operations, or exploit payloads.
"""
import argparse
import hmac
import ipaddress
import json
import os
import socket
from pathlib import Path
from urllib.parse import urlsplit

from scope_policy import load_policy
from read_only_policy import approved_readonly
from secure_transport import get_pinned_response
from scan_preflight import preflight

SENSITIVE = ("authorization", "cookie", "set-cookie", "x-api-key", "token", "password", "secret")
METHODS = {"GET", "HEAD"}
MAX_CASES = 20
MAX_BODY = 32768


def valid_public_host(host):
    try:
        answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        return bool(answers) and all(ipaddress.ip_address(x[4][0]).is_global for x in answers)
    except (OSError, ValueError):
        return False


def check_case_shape(case):
    if not isinstance(case, dict) or set(case) - {"id", "url", "method", "expect", "fixture"}:
        raise ValueError("Invalid case fields")
    if not isinstance(case.get("id"), str) or not case["id"].replace("-", "").replace("_", "").isalnum():
        raise ValueError("Case id must be an alphanumeric identifier")
    if case.get("method", "GET") not in METHODS:
        raise ValueError("Only GET and HEAD are supported")
    if not isinstance(case.get("url"), str):
        raise ValueError("Each case needs an exact URL")
    expected = case.get("expect")
    if not isinstance(expected, dict) or set(expected) - {"status", "json_fields", "body_sha256"}:
        raise ValueError("Unsupported expectations")
    if "status" in expected and (type(expected["status"]) is not int or not 100 <= expected["status"] <= 599):
        raise ValueError("Invalid expected status")
    if "json_fields" in expected and (not isinstance(expected["json_fields"], dict) or
                                      len(expected["json_fields"]) > 15 or
                                      any(not isinstance(k, str) or not k.startswith("$.") for k in expected["json_fields"])):
        raise ValueError("JSON field paths must start with $.")
    if "body_sha256" in expected and (not isinstance(expected["body_sha256"], str) or
                                      len(expected["body_sha256"]) != 64):
        raise ValueError("Invalid SHA-256 digest")


def extract_json_path(obj, path):
    """Minimal dot-index lookup, no filter expressions or arbitrary evaluation."""
    value = obj
    for part in path[2:].split("."):
        if not part or part.startswith("_"):
            return None, False
        if isinstance(value, dict) and part in value:
            value = value[part]
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None, False
    return value, True


def evaluate(case, status, body):
    import hashlib
    expected = case["expect"]
    evidence = []
    if "status" in expected:
        evidence.append({"assertion": "status", "passed": status == expected["status"]})
    if "body_sha256" in expected:
        evidence.append({"assertion": "body_sha256", "passed": hmac.compare_digest(
            hashlib.sha256(body).hexdigest(), expected["body_sha256"].lower())})
    if "json_fields" in expected:
        try:
            parsed = json.loads(body)
        except (json.JSONDecodeError, UnicodeError):
            parsed = None
        for path, wanted in expected["json_fields"].items():
            actual, exists = extract_json_path(parsed, path)
            if isinstance(wanted, dict) and set(wanted) == {"exists"} and type(wanted["exists"]) is bool:
                passed = exists is wanted["exists"]
            else:
                passed = exists and type(actual) is type(wanted) and actual == wanted
            evidence.append({"assertion": "json_fields:" + path, "passed": bool(passed)})
    return {"id": case["id"], "status": status, "assertions": evidence,
            "result": "passed" if evidence and all(x["passed"] for x in evidence) else "needs_review"}


def run_fixture(case):
    import base64
    fixture = case.get("fixture")
    if not isinstance(fixture, dict) or set(fixture) - {"status", "body_b64"}:
        raise ValueError("Offline cases require a fixture with status and body_b64")
    body = base64.b64decode(fixture["body_b64"], validate=True)
    if len(body) > MAX_BODY:
        raise ValueError("Fixture too large")
    return evaluate(case, int(fixture["status"]), body)


def run_live(case, policy, token):
    target = case["url"]
    if not approved_readonly(target, policy, case.get("method", "GET")):
        raise ValueError("Case not in exact approved read-only endpoint list")
    if not token:
        raise ValueError("Missing secret for authenticated checks")
    response = get_pinned_response(
        target, case.get("method", "GET"),
        headers={"Authorization": "Bearer " + token},
        max_bytes=MAX_BODY,
    )
    # No raw response or authorization value is recorded in reports.
    return evaluate(case, response.status_code, response.content)


def run(config, policy_path, live=False, authorized=False, token=None):
    policy = load_policy(policy_path)
    if not isinstance(config, dict) or set(config) - {"program", "cases"}:
        raise ValueError("Invalid case configuration")
    cases = config.get("cases")
    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_CASES:
        raise ValueError("Provide 1-20 cases")
    if live and not authorized:
        raise ValueError("Live requests require explicit authorization")
    if live:
        for case in cases:
            check_case_shape(case)
            preflight(case["url"], policy, os.environ)
    ids = set()
    results = []
    for case in cases:
        check_case_shape(case)
        if case["id"] in ids:
            raise ValueError("Duplicate case id")
        ids.add(case["id"])
        if not approved_readonly(case["url"], policy, case.get("method", "GET")) and live:
            raise ValueError("Out-of-scope URL")
        results.append(run_live(case, policy, token) if live else run_fixture(case))
    return {"mode": "live-readonly" if live else "offline-fixtures",
            "program": config.get("program", ""), "cases": results,
            "note": "Assertion failures are not automatically vulnerabilities; manual impact validation required."}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cases", required=True)
    p.add_argument("--policy", default="program_policy.json")
    p.add_argument("--output", default="reports/api-assertions.json")
    p.add_argument("--live", action="store_true")
    p.add_argument("--authorized", action="store_true")
    args = p.parse_args()
    config = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    result = run(config, args.policy, args.live, args.authorized, os.getenv("TEST_ACCOUNT_BEARER_TOKEN"))
    target = Path(args.output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"mode": result["mode"], "cases": len(result["cases"]), "output": str(target)}))


if __name__ == "__main__":
    main()
