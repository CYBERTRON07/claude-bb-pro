# Authorized PlanetHoster live-scan hardening

Status: **PROPOSED / NOT RELEASED**. This branch is for review. Do not merge or enable production targets until the conditions below are verified.

## What changed

- `secure_transport.py`: Resolve all A/AAAA addresses, reject mixed/private/non-global results, connect directly to one validated IP (no second DNS lookup), set the original hostname for TLS SNI and certificate identity, disable proxies/redirects, cap body size and timeouts. A network firewall restricting egress is still recommended.
- `read_only_policy.py`: Require explicitly enumerated, exact GET/HEAD paths; block query strings, percent-encoded paths, ambiguous/traversal paths, userinfo, nonstandard ports, and known risky account/payment/support/mutation path segments.
- `scan_preflight.py`: Require protected environment authorization and explicit release flags. For PlanetHoster API, require an approved static source IP and equality with the measured runner egress IP.
- `bench.py` and `api_assertions.py`: Apply the same guards before live requests; the crawler only follows explicitly approved paths and is rate-limited. Offline fixture testing is unchanged.
- GitHub Actions live scan uses the `self-hosted`, `linux`, `approved-egress` runner labels. GitHub-hosted, ephemeral addresses are not acceptable for API whitelisting. The live workflow cannot start without a matching runner.

## Required manual setup (not performed by code)

1. **Complete current Bugcrowd review**: Confirm program enrollment, full restrictions, permission for automation, assigned test credentials, permitted methods, and which exact paths are harmless to GET.
2. **Static-egress machine**: Provision a trusted self-hosted GitHub Actions runner with a verified, fixed public egress IP and labels `self-hosted, linux, approved-egress`. Harden the host, restrict filesystem/network access, and prevent untrusted PR workflows from running on it. Put an outbound firewall in place.
3. **PlanetHoster API approval**: Submit the source IP whitelist request through the program's designated support process (manually, no support-channel automation). Verify approval before any API test.
4. **GitHub environment**: Create `authorized-security-scan` in **Settings → Environments**. Enable required reviewers where supported and review the branch/workflow that can use it. Populate *environment-scoped* variables only after verification:
    - `SCAN_APPROVAL_READY=true` — approval protection reviewed
    - `PROGRAM_RULES_REVIEWED=true` — full brief and exclusions checked
    - `AUTHORIZED_RUNNER=true` — protected fixed-egress runner reviewed
    - `LIVE_SCAN_RELEASE_APPROVED=true` — final, explicit manual release
    - `API_IP_WHITELIST_APPROVED=true` — ONLY after PlanetHoster accepts the approved runner IP
    - `APPROVED_EGRESS_IP=<approved public IPv4/IPv6>` — exact IP approved
    - `CLAUDE_MODEL=<account-supported model ID>` — optional
    - `ANTHROPIC_API_KEY` secret if Claude review is requested
5. **Active policy**: Keep `program_policy.json` default-deny until every prerequisite is satisfied. Then a separate code-reviewed change may allow a *small set* of exact GET/HEAD URLs using `approved_readonly_paths` per enabled host. Paths containing account mutation, DNS record changes, payments, orders, support tickets, etc. are blocked even if added to the policy. The draft `programs/planethoster.draft.json` remains disabled.
6. **Validation**: Review CI tests, inspect runner egress, check the program's rate limits, verify report redaction and update authorization status regularly. The workflow's scan invokes at most 20 pages with depth 2 and 2 seconds minimum between requests.

## Key limitations

- `SCAN_APPROVAL_READY` and other GitHub variables are **declarations**, not a cryptographic receipt of program approval. Reviewers must verify each change.
- The source-IP check only establishes equality between reported egress IP and the configured address. It cannot prove PlanetHoster's actual approval. Documentation/confirmation is required.
- TLS pinning here means **destination IP pinning and certificate-hostname validation**, not certificate pinning. The remote DNS answers can still legitimately change across requests.
- HTTP GET can have side effects in poorly designed applications. Only explicitly reviewed, harmless paths are permitted.
- This implementation is not automatic business-logic exploitation, complete vulnerability discovery, or proof of a bounty-valid issue.
- No real PlanetHoster requests have been performed by this branch.

## Verification commands (safe; no live traffic)

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m compileall -q secure_transport.py read_only_policy.py scan_preflight.py bench.py api_assertions.py
```

To assess environment readiness without a scan, inspect `program_policy.json`, GitHub environment controls and authorized-runner labels. Do not start `authorized-scan.yml` until explicitly approved.
