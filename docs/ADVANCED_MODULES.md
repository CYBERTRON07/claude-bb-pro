# Advanced validation modules

These modules add narrow, testable capabilities. They do **not** constitute a full autonomous vulnerability scanner or permit bypassing Bugcrowd program restrictions.

## Authenticated API security checks — `api_assertions.py`

Use `examples/api_cases.offline.json` as the input schema. Offline mode checks HTTP status, explicit JSON field values or presence, and response SHA-256 digests using safe fixture data. Invoke with:

```bash
python api_assertions.py --cases examples/api_cases.offline.json
```

For explicitly authorized API testing, `--live --authorized` enables only GET/HEAD requests. It requires `TEST_ACCOUNT_BEARER_TOKEN` in the environment (do not commit the token) plus an exact enabled host in `program_policy.json`. No credential guessing, state-changing calls, rate-limit bypass, or cross-user enumeration are implemented. Avoid putting personal data in fixtures or reports.

**Important:** DNS validation does not pin the connection address, and GET endpoints may still cause side effects. Do not use live mode on PlanetHoster until source-IP whitelist approval, complete program rule review, fixed egress, server identity checks, and approved exact endpoints are established. For now use offline mode.

## Business-logic validator — `business_rules.py`

Tests assertions on redacted *offline* observations, including equality, inequality, true/false expectations, numeric bounds, and non-decreasing sequences. It does not execute transactions or navigate authenticated flows.

```bash
python business_rules.py --spec examples/business_rules.offline.json
```

## Proof-of-concept validation — `proof_validator.py`

Compares baseline and candidate *offline* response fixtures and business invariants to flag mismatches for manual assessment. It never launches exploit payloads and cannot confirm a bug bounty submission's eligibility without manual evidence.

```bash
python proof_validator.py --proof examples/proof.offline.json
```

## CI integration

`.github/workflows/offline-security-validation.yml` runs all three offline fixtures on relevant pushes or manual triggers, and uploads JSON artifacts. Main CI compiles these modules and runs all associated tests. All network-based vulnerability exploration remains behind the separate authorized scan workflow and the default-deny `program_policy.json`.

## PlanetHoster-specific gates

- Only five exact hosts documented in `programs/planethoster.draft.json`, all disabled.
- API requests need approved source-IP whitelisting.
- No automation of support channels; no DoS.
- No purchases, DNS mutations, cross-account data access, or password changes.
- Researcher-assigned identities and the full current Bugcrowd brief must be validated before configuring even read-only tests.
