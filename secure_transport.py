"""Pinned-IP, TLS-verified, direct-connection HTTPS GET/HEAD transport.

Each request resolves and validates ALL A/AAAA answers, then connects to a
selected numeric IP while using the original hostname for SNI and certificate
verification. Redirects and proxies are never followed/used. Response bodies
are bounded. This protects against DNS rebinding between validation and connect;
it does NOT replace firewall egress controls or operator-approved scope.
"""
import ipaddress
import socket
from urllib.parse import urlsplit

MAX_RESPONSE_BYTES = 1_000_000


class TransportDenied(ValueError):
    pass


def resolve_public_addresses(hostname):
    try:
        records = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except (OSError, ValueError) as exc:
        raise TransportDenied("Hostname could not be resolved") from exc
    addresses = sorted(set(item[4][0] for item in records))
    if not addresses:
        raise TransportDenied("No DNS A/AAAA records")
    try:
        if not all(ipaddress.ip_address(address).is_global for address in addresses):
            raise TransportDenied("Non-public DNS address detected")
    except ValueError as exc:
        raise TransportDenied("Invalid DNS response") from exc
    return addresses


def get_pinned_response(url, method="GET", headers=None, max_bytes=MAX_RESPONSE_BYTES):
    """Return an httpx.Response without doing any DNS lookup at connection time."""
    import httpx
    import urllib3

    if method not in {"GET", "HEAD"}:
        raise TransportDenied("Only GET/HEAD may be sent")
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.username or
            parts.password or parts.port not in (None, 443) or parts.fragment):
        raise TransportDenied("Only standard HTTPS URLs are supported")
    host = parts.hostname.lower().rstrip(".")
    if any(ord(c) < 33 or ord(c) > 126 for c in url):
        raise TransportDenied("Invalid control or non-ASCII URL character")
    addresses = resolve_public_addresses(host)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    request_headers = {"Host": host, "User-Agent": "CLAUDE-BB-PRO-Scoped/1.0", "Accept": "*/*"}
    if headers:
        for name, value in headers.items():
            if name.lower() in {"host", "connection", "proxy-authorization", "transfer-encoding"}:
                raise TransportDenied("Caller cannot override connection headers")
            if any(c in str(value) for c in "\r\n") or any(c in str(name) for c in "\r\n"):
                raise TransportDenied("Invalid header")
            request_headers[name] = value
    # No proxy manager; literal IP prevents second DNS resolution of the host.
    connection = urllib3.HTTPSConnectionPool(
        host=addresses[0], port=443, server_hostname=host, assert_hostname=host,
        cert_reqs="CERT_REQUIRED", retries=False, maxsize=1, block=True,
        timeout=urllib3.Timeout(connect=5.0, read=8.0))
    response = None
    try:
        response = connection.request(method, path, headers=request_headers,
                                      redirect=False, preload_content=False, retries=False)
        body = response.read(max_bytes + 1)
        if len(body) > max_bytes:
            raise TransportDenied("Response body exceeds configured limit")
        raw_headers = list(response.headers.items())
        return httpx.Response(response.status, headers=raw_headers, content=body,
                              request=httpx.Request(method, url))
    finally:
        if response is not None:
            response.close()
        connection.close()
