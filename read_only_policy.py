"""Strict, explicitly reviewed read-only request gate.

A target is eligible only when the exact host, canonical HTTPS URL, path,
method and purpose have been approved. The gate is additional to scope_policy.
"""
import re
from urllib.parse import unquote, urlsplit

from scope_policy import allowed

BLOCKED_SEGMENTS = {
    "support", "supports", "ticket", "tickets", "contact", "messages",
    "logout", "signout", "delete", "remove", "destroy", "cancel", "terminate",
    "checkout", "charge", "pay", "payment", "payments", "order", "orders",
    "purchase", "purchases", "billing", "invoices", "refund", "transfer",
    "password", "reset", "email", "dns", "zone", "records", "domains",
    "admin", "configuration", "settings",
}


def canonical_path(url):
    parsed = urlsplit(url)
    if parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError("Query strings, fragments and URL credentials are forbidden")
    if parsed.scheme != "https" or parsed.port not in (None, 443) or not parsed.hostname:
        raise ValueError("Only HTTPS on port 443 is permitted")
    raw = parsed.path or "/"
    # Reject percent-encoded separators, traversal and ambiguous paths rather
    # than attempting to normalize them differently from the upstream server.
    if "%" in raw or "//" in raw or "\\" in raw or not raw.startswith("/"):
        raise ValueError("Non-canonical or encoded paths are forbidden")
    if any(seg in (".", "..") for seg in raw.split("/")):
        raise ValueError("Path traversal is forbidden")
    if re.search(r"[\x00-\x1f\x7f]", raw):
        raise ValueError("Control characters forbidden")
    return raw


def approved_readonly(url, policy, method="GET"):
    if method not in ("GET", "HEAD") or not allowed(url, policy):
        return False
    try:
        path = canonical_path(url)
    except (ValueError, TypeError):
        return False
    host = urlsplit(url).hostname.lower().rstrip(".")
    domain = policy.get("domains", {}).get(host, {})
    # Exact paths only. No globbing, wildcards or prefix matching.
    paths = domain.get("approved_readonly_paths", [])
    if not isinstance(paths, list) or path not in paths:
        return False
    segments = {part.lower() for part in path.split("/") if part}
    return not bool(segments & BLOCKED_SEGMENTS)
