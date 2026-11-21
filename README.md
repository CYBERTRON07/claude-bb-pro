# CLAUDE-BB PRO

Authorized, scope-controlled web security assessment starter. GitHub Actions runs tests on pushes; a separate manually triggered workflow runs a bounded scan only after approval and a configured scope policy.

## Getting started

1. Copy `program_policy.example.json` to `program_policy.json` and replace the placeholder with domains you are explicitly authorized to assess.
2. Set the GitHub Actions environment `authorized-security-scan` and configure required reviewers where supported.
3. Run the **CI** workflow on push. Use **Authorized security scan** manually after configuring the policy and approving the environment.
4. Download JSON/Markdown results from the workflow's artifacts.

No API keys should be committed. The scanner is a non-destructive baseline, not a comprehensive exploitation or business-logic engine. See `docs/TEST_MATRIX.md`.
