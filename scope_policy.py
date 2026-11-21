import fnmatch
import ipaddress
import json
from urllib.parse import urlsplit

def load_policy(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)

def allowed(url, policy):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return False
    if parsed.port not in (None, 443):
        return False
    host = parsed.hostname.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    if any(fnmatch.fnmatchcase(host, x.lower()) for x in policy.get("out_of_scope_domains", [])):
        return False
    domain = policy.get("domains", {}).get(host)
    if not domain or not domain.get("enabled", False):
        return False
    path = parsed.path or "/"
    patterns = policy.get("excluded_paths", []) + domain.get("excluded_paths", [])
    return not any(fnmatch.fnmatchcase(path, p) for p in patterns)

def check_enabled(host, category, policy):
    domain = policy.get("domains", {}).get(host.lower(), {})
    excluded = set(policy.get("excluded_categories", [])) | set(domain.get("excluded_categories", []))
    return category not in excluded and category in domain.get("enabled_checks", [])
