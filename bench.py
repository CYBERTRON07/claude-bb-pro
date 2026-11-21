"""Bounded, authorized web assessment baseline. Not an exploitation engine."""
import argparse
import ipaddress
import json
import os
import socket
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

from scope_policy import allowed, check_enabled, load_policy
from vrt_catalog import VRT

def public_dns(host):
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        return bool(records) and all(ipaddress.ip_address(item[4][0]).is_global for item in records)
    except (OSError, ValueError):
        return False

def normalize(url):
    p = urlsplit(url)
    return urlunsplit((p.scheme.lower(), p.netloc.lower(), p.path or "/", p.query, ""))

def inspect(url, response, policy):
    host = urlsplit(url).hostname
    found = []
    def add(category, observation):
        if check_enabled(host, category, policy):
            found.append({"url": url, "check": category, "observation": observation,
                          "vrt": VRT.get(category, {}), "status": "unverified"})
    if "strict-transport-security" not in response.headers:
        add("headers", "HSTS header not observed; impact must be assessed")
    if "content-security-policy" not in response.headers:
        add("headers", "CSP header not observed; not independently a vulnerability")
    for cookie in response.headers.get_list("set-cookie"):
        if "secure" not in cookie.lower():
            add("cookies", "Cookie without Secure attribute; sensitivity unverified")
        if "httponly" not in cookie.lower():
            add("cookies", "Cookie without HttpOnly attribute; sensitivity unverified")
    if response.headers.get("access-control-allow-origin") == "*" and response.headers.get("access-control-allow-credentials", "").lower() == "true":
        add("cors", "Wildcard origin with credentials header; browser exploitability unverified")
    return found

def scan(url, policy, max_pages, depth, rate, public_only):
    import httpx
    from bs4 import BeautifulSoup
    start = normalize(url)
    if not allowed(start, policy):
        raise ValueError("Target is not an enabled exact HTTPS host in policy")
    if public_only and not public_dns(urlsplit(start).hostname):
        raise ValueError("Target does not resolve exclusively to public IP addresses")
    queue = deque([(start, 0)])
    visited, findings, endpoints, errors = set(), [], set(), []
    with httpx.Client(follow_redirects=False, timeout=10.0, trust_env=False,
                      headers={"User-Agent": "CLAUDE-BB-PRO-Authorized-Assessment/1.0"}) as client:
        while queue and len(visited) < max_pages:
            current, level = queue.popleft()
            if current in visited or not allowed(current, policy):
                continue
            host = urlsplit(current).hostname
            if public_only and not public_dns(host):
                errors.append({"url": current, "error": "DNS public-address validation failed"})
                continue
            visited.add(current)
            try:
                response = client.get(current)
                findings.extend(inspect(current, response, policy))
                endpoints.add(current)
                if level < depth and "text/html" in response.headers.get("content-type", "").lower():
                    soup = BeautifulSoup(response.text[:1_000_000], "html.parser")
                    for tag in soup.select("a[href], form[action], script[src]"):
                        candidate = tag.get("href") or tag.get("action") or tag.get("src")
                        if not candidate:
                            continue
                        target = normalize(urljoin(current, candidate))
                        if allowed(target, policy) and target not in visited:
                            queue.append((target, level + 1))
            except httpx.HTTPError as exc:
                errors.append({"url": current, "error": type(exc).__name__})
            time.sleep(max(rate, 0.5))
    return {"target": start, "timestamp": datetime.now(timezone.utc).isoformat(),
            "visited": sorted(visited), "endpoints": sorted(endpoints),
            "findings": findings, "errors": errors}

def claude_review(result):
    import anthropic
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise ValueError("ANTHROPIC_API_KEY missing")
    model = os.environ.get("CLAUDE_MODEL", "claude-sonnet-4-5")
    client = anthropic.Anthropic(api_key=key)
    observations = result["findings"][:30]
    if not observations:
        return "No observations to review."
    prompt = ("Review these security observations defensively. Distinguish missing best-practice controls "
              "from demonstrated vulnerabilities. Do not claim exploitation, impact, or valid bounty "
              "findings without evidence. Provide safe manual verification steps only.\n"
              + json.dumps(observations))
    msg = client.messages.create(model=model, max_tokens=1200,
        messages=[{"role": "user", "content": prompt}])
    return "\n".join(block.text for block in msg.content if getattr(block, "type", "") == "text")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--url", required=True)
    p.add_argument("--policy", default="program_policy.json")
    p.add_argument("--authorized", action="store_true")
    p.add_argument("--public-only", action="store_true")
    p.add_argument("--max-pages", type=int, default=50)
    p.add_argument("--depth", type=int, default=3)
    p.add_argument("--rate", type=float, default=1)
    p.add_argument("--output", default="reports")
    p.add_argument("--claude", action="store_true")
    args = p.parse_args()
    if not args.authorized:
        p.error("--authorized is required")
    if not (1 <= args.max_pages <= 100 and 0 <= args.depth <= 5 and args.rate >= 0.5):
        p.error("Scan bounds exceeded")
    policy = load_policy(args.policy)
    result = scan(args.url, policy, args.max_pages, args.depth, args.rate, args.public_only)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = ["# Authorized assessment report", "", "Target: " + result["target"], "",
             "This is a preliminary, non-exploitative assessment. Findings are unverified.", "",
             "## Observations"]
    for finding in result["findings"]:
        lines.append("- **" + finding["check"] + "** at " + finding["url"] + ": " + finding["observation"])
    if args.claude:
        lines.extend(["", "## Claude evidence review", "", claude_review(result)])
    (out / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"pages": len(result["visited"]), "observations": len(result["findings"]), "output": str(out)}))

if __name__ == "__main__":
    main()
