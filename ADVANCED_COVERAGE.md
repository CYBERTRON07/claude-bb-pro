# Advanced coverage roadmap

The current project is an authorized, bounded, non-destructive web assessment baseline. It does not automatically exploit vulnerabilities or determine Bugcrowd validity.

Future modules (not implemented): policy-aware subdomain discovery; JavaScript route discovery; OpenAPI/GraphQL schema inventory; authenticated role comparison using dedicated test accounts; IDOR/BOLA/BFLA checks; stateful business workflow invariants; evidence capture; VRT mapping verified against official program-specific rules.

Before enabling any active module: require written authorization, explicit per-host and per-path scope, excluded-category enforcement, rate limits, safe methods, audit logging, and manual review for state-changing operations.

GitHub Actions is not a substitute for a dedicated assessment runner when targets are private, require VPN, or block GitHub-hosted runners. Never store credentials in committed policy files.
