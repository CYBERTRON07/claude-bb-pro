# PlanetHoster Bugcrowd program — draft scope profile

Source: https://bugcrowd.com/engagements/planethosterinc

This profile was derived from the researcher-provided program excerpt on 2026-11-21. The program's complete, current **Out-of-Scope** and **Things to know** sections were not available in full. It is **not approved for execution** and is not the active `program_policy.json`.

## Exact listed targets

| Host | Notes |
| --- | --- |
| `my.planethoster.com` | Customer/account portal; test account needed for authenticated checks |
| `api.planethoster.net` | Domain API `/reseller-api/` and World API `/world-api/`; IP whitelist must be approved |
| `world.planethoster.net` | Hosting portal |
| `mg.n0c.com` | Listed management web target |
| `www.planethoster.com` | Public site |

No wildcards. All other domains and subdomains are **out of scope**. The example uses `out_of_scope_domains: ["*"]` and all target `enabled` fields are false, so this profile blocks all requests even if loaded directly.

## Program focus areas (from researcher-provided brief)

- Domain names, DNS management, order form
- Access to other users' accounts or information — assess only with permitted test identities and minimal evidence; do not access unrelated users' data
- Information that should not be available
- User passwords — do not harvest, disclose, or change third-party credentials
- World hosting panel

## Out-of-scope rules explicitly supplied

1. **Any type of DDoS or DoS attack** — the environment is production.
2. **Automated testing on support channels**.

Additional protective constraints below are *our safe operating defaults*, not claims that Bugcrowd listed each item as out of scope.

## Program restrictions reflected in the profile

- No denial-of-service or distributed denial-of-service testing on production.
- No automated testing of support channels.
- Do not change the supplied test account's email address.
- Do not make automated purchases or payments or spend preloaded test account credits; require human approval and program review for payment logic experiments.
- No social engineering, destructive actions, or credential attacks.
- PlanetHoster API requires whitelisting of the researcher's source IP via the reseller portal support request; do not automate that support interaction.
- Avoid interacting with another user's data even if a possible access-control issue is suspected; use explicitly authorized test identities and report minimal/redacted evidence.

## Before activation

1. Read the *entire* current Bugcrowd brief including complete out-of-scope list, rate limits, rules and permitted automation. Re-check it before each engagement.
2. Confirm enrollment, test account eligibility, and accepted testing methods.
3. For API checks, obtain written IP whitelist approval; identify the actual egress IP of your scan runner. GitHub-hosted runner IPs may change — a fixed egress/self-hosted runner may be needed.
4. Define only permitted non-destructive paths and methods. The current crawler can only make GET requests to discovered in-scope links; it does not test authenticated business logic or exploit vulnerabilities.
5. Set up the protected GitHub environment, required reviewers where supported, and the secret/variable configuration described in `docs/GITHUB_SETUP.md`.
6. After completing all of the above, explicitly review a proposed change to `program_policy.json`. Do **not** copy this draft directly into the active policy or enable all five hosts by default.

## Reporting

Treat header/cookie/CORS observations as hints, not automatically valid bounty findings. Validate impact manually and map confirmed issues to the program's then-current Bugcrowd VRT. No automated submissions or guaranteed rewards.
