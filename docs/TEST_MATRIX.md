# Test coverage and limitations

| Area | Status |
| --- | --- |
| Exact host allowlisting and excluded paths | Implemented |
| Bounded HTML link crawling | Implemented |
| Passive headers/cookie/CORS observations | Implemented |
| Public DNS check before requests | Implemented; not a DNS pinning guarantee |
| Claude evidence review | Optional, API key required |
| GitHub Actions CI and manual scan | Configured; requires environment and policy |
| Automatic subdomain enumeration | Not implemented |
| Authenticated API/BOLA/IDOR checks | Not implemented |
| SQL injection / XSS exploitation | Not implemented |
| Business logic workflow validation | Not implemented |
| Bugcrowd report acceptance | Never guaranteed |

Do not test targets without authorization. Avoid destructive tests, account compromise, payment actions, user data access, DoS and high-rate traffic. Use dedicated test accounts and manual review for business logic. Treat all observations as unverified until evidence supports a concrete security impact.

## Required GitHub setup

1. Create an Actions environment named `authorized-security-scan` and require reviewers if available.
2. Copy `program_policy.example.json` to `program_policy.json`, replace examples with real authorized hosts, and commit it. No credentials.
3. Optionally add `ANTHROPIC_API_KEY` to Actions secrets and `CLAUDE_MODEL` to Actions variables.
4. Trigger **Authorized security scan** manually and explicitly confirm authorization.
5. Download the report artifact and manually validate all observations.
