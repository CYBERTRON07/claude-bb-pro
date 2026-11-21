# GitHub security scan configuration

The repository is intentionally **fail closed**. CI tests/builds run on push, but security scans require separately configured GitHub protection, target policy, and an explicit manual authorization confirmation.

## 1. Protected scan environment

Go to [Settings → Environments](https://github.com/CYBERTRON07/claude-bb-pro/settings/environments) and create an environment named `authorized-security-scan`.

- Enable **Required reviewers** if available in your plan. Choose a separate authorized reviewer; do not enable self-review where available.
- Add an **environment variable** named `SCAN_APPROVAL_READY` with value `true` **only after reviewing the environment protection settings**.
- If your plan does not support required reviewers for a private repository, leave `SCAN_APPROVAL_READY` unset and keep scans disabled until an equivalent approval process is in place.

Do not set this variable in normal repository-level variables; set it in the protected environment.

## 2. Claude credentials

Go to [Actions secrets](https://github.com/CYBERTRON07/claude-bb-pro/settings/secrets/actions) and create the secret `ANTHROPIC_API_KEY`. Create an Actions variable `CLAUDE_MODEL` containing a model ID available to your Anthropic account. Verify the model name in Anthropic's current API documentation before setting it.

Claude is optional. When the workflow's `claude` input is disabled, an Anthropic key is not needed. The scanner will explicitly error when Claude review is requested but the secret is missing.

Do not put API keys in workflows, committed JSON files, GitHub issues, or chat.

## 3. Authorized targets

Edit `program_policy.json` and enter only **exact HTTPS hosts** you have permission to test. Example (replace domain placeholders *only* with your explicitly authorized targets):

```json
{
  "program": "Written authorization and program reference",
  "out_of_scope_domains": ["*.excluded.example"],
  "excluded_paths": ["/logout*", "/delete*", "/checkout/submit*"],
  "excluded_categories": ["denial_of_service", "social_engineering", "destructive_test", "credential_attack"],
  "domains": {
    "app.authorized.example": {
      "enabled": true,
      "excluded_paths": ["/billing/charge*"],
      "enabled_checks": ["headers", "cookies"],
      "excluded_categories": []
    }
  }
}
```

The shipped default policy has no permitted hosts and denies all paths. Do not bypass or remove the scope guard before receiving authorization. The crawler checks explicit allowlisted hosts and excluded paths; redirect following is disabled. Current public DNS checks do not guarantee IP pinning against DNS rebinding, so do not point the scanner at untrusted hosts or private endpoints.

## 4. Validate CI and invoke a scan

Inspect [Actions](https://github.com/CYBERTRON07/claude-bb-pro/actions) for the latest CI run. Go to **Authorized security scan → Run workflow** and enter a URL that matches the committed policy exactly. Set `authorization` to true only when the written authorization and program scope allow the test. Choose `claude` if configured.

The workflow has an environment gate, a `SCAN_APPROVAL_READY` guard, a pre-install scope check, hard limits on requests, and uploads JSON/Markdown artifacts. Any gate failure stops scanning.

## Limits

This starter detects only preliminary header/cookie/CORS observations while crawling HTML. It does not run exploit chains, business-logic tests, authenticated IDOR/BOLA, automatic subdomain enumeration, or full bug-bounty validation. Findings require manual verification.
