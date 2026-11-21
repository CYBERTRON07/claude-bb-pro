"""Fail-closed preflight for approved, static-egress bug bounty runners."""
import argparse
import ipaddress
import os
from urllib.parse import urlsplit

from read_only_policy import approved_readonly
from scope_policy import load_policy


def preflight(target, policy, env):
    if env.get("SCAN_APPROVAL_READY") != "true":
        raise ValueError("Protected environment approval not confirmed")
    if env.get("LIVE_SCAN_RELEASE_APPROVED") != "true":
        raise ValueError("Live scans are disabled until explicitly released")
    if env.get("PROGRAM_RULES_REVIEWED") != "true":
        raise ValueError("Current complete program rules have not been approved")
    if env.get("AUTHORIZED_RUNNER") != "true":
        raise ValueError("Self-hosted runner has not been approved")
    if not approved_readonly(target, policy, "GET"):
        raise ValueError("Target is not in exact approved read-only paths")
    host = urlsplit(target).hostname
    if host in {"api.planethoster.net"}:
        if env.get("API_IP_WHITELIST_APPROVED") != "true":
            raise ValueError("PlanetHoster API source IP approval is required")
        claimed = env.get("APPROVED_EGRESS_IP", "")
        actual = env.get("CURRENT_EGRESS_IP", "")
        try:
            if not (ipaddress.ip_address(claimed).is_global and
                    ipaddress.ip_address(actual).is_global and
                    claimed == actual):
                raise ValueError("Runner egress IP does not match approved public IP")
        except ValueError as exc:
            raise ValueError("API runner egress IP invalid or not whitelisted") from exc
    return {"target": target, "approved": True, "api_whitelist_gate": host == "api.planethoster.net"}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--url", required=True)
    p.add_argument("--policy", default="program_policy.json")
    args = p.parse_args()
    preflight(args.url, load_policy(args.policy), os.environ)
    print("Approved read-only target and execution prerequisites validated")


if __name__ == "__main__":
    main()
