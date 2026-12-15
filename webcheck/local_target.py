"""Strict loopback-only target policy for explicitly authorized local scans.

This module is the single source of truth for what "local" means in WebCheck:
the loopback interface of the machine running the assessment engine, nothing
else. It intentionally permits only

* the exact hostname ``localhost`` (RFC 6761 names, resolved through the
  system resolver and then *verified* to produce loopback answers only), and
* literal IPv4 addresses in ``127.0.0.0/8``, and
* the literal IPv6 address ``::1``.

It rejects every other address class — private LAN ranges, link-local and
cloud-metadata destinations, ULA/IPv6 private space, mapped or scoped
representations, decimal/hex/octal short forms of 127.0.0.1, and any
hostname that merely *resolves* to loopback (public DNS-rebinding domains
such as ``localtest.me`` are rejected by name, before any lookup happens).

Nothing in this module performs network I/O except :func:`validate_local_url`
which is purely structural. Resolution lives in ``webcheck.http_client`` so
the bounded resolver machinery stays in one place.

Enabling local targets always requires an explicit caller decision
(``allow_local=True``); there is no shared switch, environment default or
heuristic that turns it on implicitly.
"""

from urllib.parse import urlsplit

from webcheck.url_validator import validate_url

MAX_URL_LENGTH = 2048

# Exact allowed loopback hostnames (after lower-casing and removing one
# trailing root label). Anything else must be a loopback IP literal.
LOOPBACK_NAMES = frozenset({"localhost"})


def is_loopback_ip(value: str) -> bool:
    """Return whether *value* is a strict loopback IP literal.

    IPv4-mapped IPv6 (``::ffff:127.0.0.1``) and scoped literals (``%eth0``)
    are rejected on purpose: the policy accepts only canonical forms so no
    representation trick can widen the destination set.
    """
    import ipaddress

    if not isinstance(value, str) or "%" in value:
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return False
        return address == ipaddress.IPv6Address("::1")
    return address in ipaddress.ip_network("127.0.0.0/8")


def is_loopback_host(host: str) -> bool:
    """Return whether an already-normalized hostname is approved for local scans."""
    if not isinstance(host, str) or not host:
        return False
    candidate = host.lower().removesuffix(".")
    if candidate in LOOPBACK_NAMES:
        return True
    return is_loopback_ip(candidate)


def is_loopback_url(url: str) -> bool:
    """Cheap structural check: does this URL *look* like a loopback target?

    Used to decide whether ``allow_local`` is required before any validation
    work happens. It never performs DNS.
    """
    if not validate_url(url):
        return False
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return False
    if host is None or port == 0:
        return False
    return is_loopback_host(host)


def validate_local_url(url: str) -> str:
    """Validate a loopback target and return its normalized form.

    The local grammar is like the public one (HTTP(S) only, no credentials,
    no fragment, bounded length, safe path characters) with two deliberate
    differences required by development servers:

    * **custom ports are allowed** (``3000``, ``5173``, ``8000``, ...), and
    * **query strings are allowed** (they are sent verbatim and never
      interpreted).

    Args:
        url: Candidate URL.

    Returns:
        The normalized URL: lower-cased host, canonical IPv6 brackets, the
        path and query preserved, fragment dropped (fragments are never sent
        over HTTP).

    Raises:
        ValueError: If the URL is not an approved loopback target.
    """
    if (
        not isinstance(url, str)
        or not url
        or len(url) > MAX_URL_LENGTH
        or "\\" in url
        or not url.isprintable()
        or any(char.isspace() for char in url)
    ):
        raise ValueError("Invalid local URL")

    if not validate_url(url):
        raise ValueError("Invalid local URL")

    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Invalid local URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials in local URLs are not supported")
    if parsed.fragment:
        raise ValueError("Fragments are not sent to the server")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid local port") from None
    if port == 0:
        raise ValueError("Port 0 is not a valid destination")

    host = (parsed.hostname or "").lower().removesuffix(".")
    if not is_loopback_host(host):
        raise ValueError("Local scans accept only loopback destinations")

    # Canonical authority form: brackets for IPv6 literals, otherwise as-is.
    if ":" in host:
        authority = f"[{host}]"
    else:
        authority = host
    if port is not None:
        authority = f"{authority}:{port}"

    path = parsed.path or "/"
    if not path.startswith("/"):
        raise ValueError("Invalid local path")
    # Same conservative path grammar as the public policy: printable ASCII
    # subset, no dot-segments, no encoded separators, no empty segments.
    import re
    from urllib.parse import unquote

    if (
        not re.fullmatch(r"/[a-zA-Z0-9_~./%+-]*", path)
        or "//" in path
        or re.search(r"%(?![0-9a-fA-F]{2})|%(?:2f|5c|25|3f|23)", path, re.IGNORECASE)
        or not unquote(path, errors="strict").isprintable()
        or set(unquote(path).split("/")) & {".", ".."}
    ):
        raise ValueError("Invalid local path")

    query = parsed.query
    if query and (
        len(query) > 1024
        or not query.isprintable()
        or any(char.isspace() for char in query)
        or "\\" in query
    ):
        raise ValueError("Invalid local query")

    normalized = f"{parsed.scheme}://{authority}{path}"
    if query:
        normalized += "?" + query
    if len(normalized) > MAX_URL_LENGTH:
        raise ValueError("URL too long")
    return normalized


def same_origin(url_a: str, url_b: str) -> bool:
    """Return whether two URLs share scheme, host and port exactly."""
    try:
        a, b = urlsplit(url_a), urlsplit(url_b)
        return (a.scheme, a.hostname, a.port) == (b.scheme, b.hostname, b.port)
    except ValueError:
        return False


__all__ = [
    "LOOPBACK_NAMES",
    "is_loopback_host",
    "is_loopback_ip",
    "is_loopback_url",
    "same_origin",
    "validate_local_url",
]
