"""Network layer: URL validation, destination policy, DNS, and pinned HTTP(S).

This module is the single place where WebCheck touches the network. It
deliberately bypasses environment-configured proxies and instead connects
directly to an IP address chosen from a validated DNS response, so the
destination is always syntactically valid and policy-approved before any
bytes are sent. Redirects are never followed here; the scanner revalidates
every hop through :func:`target`.

Three policies live side by side:

* ``validate_url`` — structural grammar (public and local share it);
* :func:`is_loopback_host` / :func:`validate_local_url` — the loopback-only
  opt-in policy used when the operator passed ``--allow-local``;
* :func:`is_approved_public_ip` / :func:`resolve_public_host` — the default
  policy that accepts only globally routable unicast addresses.
"""

from __future__ import annotations

import http.client
import ipaddress
import math
import re
import select
import socket
import ssl
import threading
import time
import unicodedata
from datetime import UTC, datetime
from html.parser import HTMLParser  # noqa: F401  (re-exported for checks.html)
from http.client import HTTPException, HTTPResponse
from typing import Any
from urllib.parse import unquote, urlsplit

import dns.exception
import dns.resolver
import idna

# Stable identifier for outbound requests so operators can recognize the tool
# in their logs.
USER_AGENT = "WebCheckReport/1.0"

# Sampled HTML body cap for the first response.
LIMIT = 131072
MAX_URL_LENGTH = 2048
_MAX_OPERATION_TIMEOUT_SECONDS = 300.0

# ``socket.getaddrinfo`` is a blocking system resolver call with no timeout
# parameter. Run a bounded number of these in daemon threads so callers can
# stop waiting after their DNS budget expires; repeated stalled lookups
# cannot create an unbounded number of resolver threads.
_MAX_PENDING_DNS_LOOKUPS = 4
_DNS_LOOKUP_SLOTS = threading.BoundedSemaphore(_MAX_PENDING_DNS_LOOKUPS)

# Exact allowed loopback hostnames (after lower-casing and removing one
# trailing root label). Anything else must be a loopback IP literal.
LOOPBACK_NAMES = frozenset({"localhost"})


# --------------------------------------------------------------------------
# Structural URL validation
# --------------------------------------------------------------------------


def validate_url(url: str) -> bool:
    """Return whether *url* is a well-formed HTTP or HTTPS URL.

    Syntax only: no DNS, no sockets. The network policy layers above decide
    whether the destination is allowed.
    """
    if (
        not isinstance(url, str)
        or not url
        or len(url) > MAX_URL_LENGTH
        or "\\" in url
        or not url.isprintable()
    ):
        return False
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            return False
        if (
            not parsed.hostname
            or parsed.username is not None
            or parsed.netloc.endswith(":")
        ):
            return False
        if any(char.isspace() for char in url):
            return False
        if parsed.port is not None and not (1 <= parsed.port <= 65535):
            return False
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Loopback-only policy (requires the explicit --allow-local opt-in)
# --------------------------------------------------------------------------


def is_loopback_ip(value: str) -> bool:
    """Return whether *value* is a strict loopback IP literal.

    IPv4-mapped IPv6 (``::ffff:127.0.0.1``) and scoped literals (``%eth0``)
    are rejected on purpose: only canonical forms pass, so no representation
    trick can widen the destination set.
    """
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

    Used to decide whether ``--allow-local`` is required before any
    validation work happens. It never performs DNS.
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

    Like the public grammar (HTTP(S) only, no credentials, no fragment,
    bounded length, safe path characters) with two deliberate differences
    required by development servers: custom ports and query strings are
    allowed. Raises ``ValueError`` when the URL is not an approved
    loopback target.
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

    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority = f"{authority}:{port}"

    path = parsed.path or "/"
    if not path.startswith("/"):
        raise ValueError("Invalid local path")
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
        normalized += f"?{query}"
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


# --------------------------------------------------------------------------
# Public address policy
# --------------------------------------------------------------------------


def is_approved_public_ip(value: str) -> bool:
    """Allow globally reachable unicast addresses without IPv6 scope IDs.

    ``is_global`` is necessary but not sufficient: multicast can classify as
    global, scoped IPv6 depends on a local interface, and IPv4-mapped IPv6
    must be judged by the embedded IPv4 address. Transition/documentation
    prefixes and the Azure platform VIP are excluded explicitly.
    """
    if not isinstance(value, str) or "%" in value:
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False

    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped

    if address.version == 6 and any(
        address in ipaddress.ip_network(net)
        for net in ("2002::/16", "2001::/32", "3fff::/20")
    ):
        return False
    if address.version == 4 and address in ipaddress.ip_network("192.0.0.0/24"):
        return False
    if str(address) == "168.63.129.16":  # Azure platform virtual IP
        return False
    if address.version == 6 and address not in ipaddress.ip_network("2000::/3"):
        return False
    return (
        address.is_global
        and not address.is_multicast
        and not address.is_unspecified
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_private
        and not address.is_reserved
    )


# --------------------------------------------------------------------------
# Bounded DNS resolution
# --------------------------------------------------------------------------


def _validate_timeout(timeout: float) -> float:
    """Return a finite positive timeout or raise a clear ValueError."""
    message = (
        "Timeout must be a finite positive number no greater than "
        f"{_MAX_OPERATION_TIMEOUT_SECONDS:g} seconds"
    )
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError(message)
    try:
        numeric_timeout = float(timeout)
    except (OverflowError, ValueError):
        raise ValueError(message) from None
    if (
        not math.isfinite(numeric_timeout)
        or numeric_timeout <= 0
        or numeric_timeout > _MAX_OPERATION_TIMEOUT_SECONDS
    ):
        raise ValueError(message)
    return numeric_timeout


def _bounded_getaddrinfo(host: str, port: int, timeout: float):
    """Wait at most *timeout* seconds for a bounded background DNS lookup.

    Python's system resolver cannot be forcibly cancelled safely. If it
    outlives this wait, its daemon thread keeps one of the small, fixed
    number of resolver slots until the call finishes.
    """
    timeout = _validate_timeout(timeout)
    wait_started = time.monotonic()

    if not _DNS_LOOKUP_SLOTS.acquire(timeout=timeout):
        raise TimeoutError("DNS resolution timed out waiting for a resolver slot")

    completed = threading.Event()
    outcome: dict = {}

    def lookup():
        try:
            outcome["addresses"] = socket.getaddrinfo(
                host,
                port,
                type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP,
            )
        except Exception as error:  # noqa: BLE001 - re-raised below
            outcome["error"] = error
        finally:
            completed.set()
            _DNS_LOOKUP_SLOTS.release()

    worker = threading.Thread(target=lookup, name="webcheck-dns-lookup", daemon=True)
    try:
        worker.start()
    except Exception:
        _DNS_LOOKUP_SLOTS.release()
        raise

    remaining = timeout - (time.monotonic() - wait_started)
    if remaining <= 0 or not completed.wait(remaining):
        raise TimeoutError("DNS resolution timed out")

    error = outcome.get("error")
    if error is not None:
        raise error
    return outcome["addresses"]


def resolve_public_host(host: str, port: int, timeout: float = 10.0):
    """Return only DNS results whose resolved IP addresses are globally routable.

    Mixed answers retain public candidates while excluding private or
    otherwise disallowed ones. This is one defense-in-depth measure, not a
    complete guarantee against every SSRF or routing risk.
    """
    addresses = _bounded_getaddrinfo(host, port, timeout)
    if not addresses:
        raise OSError("Hostname did not resolve to an IP address")

    approved_addresses = []
    for address in addresses:
        if not isinstance(address, tuple) or len(address) != 5:
            raise ValueError("Malformed DNS result")
        family, kind, proto, _, sockaddr = address
        if (
            family not in (socket.AF_INET, socket.AF_INET6)
            or kind != socket.SOCK_STREAM
            or proto != socket.IPPROTO_TCP
            or not isinstance(sockaddr, tuple)
            or len(sockaddr) != (2 if family == socket.AF_INET else 4)
            or sockaddr[1] != port
            or not isinstance(sockaddr[0], str)
            or ipaddress.ip_address(sockaddr[0]).version
            != (4 if family == socket.AF_INET else 6)
        ):
            raise ValueError("Malformed DNS address")
        ip_text = sockaddr[0]
        if address[0] == socket.AF_INET6 and len(sockaddr) >= 4 and sockaddr[3] != 0:
            continue
        if is_approved_public_ip(ip_text):
            approved_addresses.append(address)

    if not approved_addresses:
        raise ValueError("No approved global destination addresses")
    return approved_addresses


def resolve_loopback(host: str, port: int, timeout: float = 10.0):
    """Resolve an approved loopback name or literal to pinned local addresses.

    Used only when the caller explicitly passed ``allow_local=True``. The
    host must be an approved loopback name or literal, and **every** address
    the system resolver returns must itself be loopback — one non-loopback
    answer fails the whole lookup closed, which defeats DNS-rebinding style
    answers for ``localhost``.
    """
    if not is_loopback_host(host):
        raise ValueError("Local scans accept only loopback destinations")

    candidate = host.removesuffix(".").lower()
    try:
        literal = ipaddress.ip_address(candidate)
    except ValueError:
        literal = None

    if literal is not None:
        return [
            (
                socket.AF_INET6 if literal.version == 6 else socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                (str(literal), port, 0, 0)
                if literal.version == 6
                else (str(literal), port),
            )
        ]

    raw = _bounded_getaddrinfo(candidate, port, timeout)
    if not raw:
        raise OSError("localhost did not resolve to an IP address")

    approved = []
    for address in raw:
        if not isinstance(address, tuple) or len(address) != 5:
            raise ValueError("Malformed DNS result")
        family, kind, proto, _, sockaddr = address
        if (
            family not in (socket.AF_INET, socket.AF_INET6)
            or kind != socket.SOCK_STREAM
            or proto != socket.IPPROTO_TCP
            or not isinstance(sockaddr, tuple)
            or len(sockaddr) != (2 if family == socket.AF_INET else 4)
            or sockaddr[1] != port
            or not isinstance(sockaddr[0], str)
        ):
            raise ValueError("Malformed DNS address")
        if family == socket.AF_INET6 and sockaddr[3] != 0:
            raise ValueError("Scoped loopback answers are not supported")
        if not is_loopback_ip(sockaddr[0]):
            raise ValueError("localhost resolved to a non-loopback address")
        if ipaddress.ip_address(sockaddr[0]).version != (
            6 if family == socket.AF_INET6 else 4
        ):
            raise ValueError("Malformed DNS address")
        approved.append(address)

    if not approved:
        raise ValueError("No approved loopback destination addresses")
    return approved[:4]


def normalize_hostname(host):
    """Normalize a DNS hostname to ASCII IDNA form, rejecting scoped literals."""
    if not host:
        raise ValueError("Hostname is required")
    if "%" in host:
        raise ValueError("Scoped IP literals are not supported")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized hostname") from exc
    if len(ascii_host) > 253:
        raise ValueError("Hostname is too long")
    labels = (
        ascii_host[:-1].split(".")
        if ascii_host.endswith(".")
        else ascii_host.split(".")
    )
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or not all(char.isalnum() or char == "-" for char in label)
        for label in labels
    ):
        raise ValueError("Invalid hostname label")
    return ascii_host


# --------------------------------------------------------------------------
# Pinned connections
# --------------------------------------------------------------------------


def connect_to_address(address_info, timeout):
    """Open a TCP socket to one exact address tuple — never a second lookup."""
    family, socktype, proto, _, sockaddr = address_info
    sock = socket.socket(family, socktype, proto)
    try:
        sock.settimeout(timeout)
        sock.connect(sockaddr)
        return sock
    except Exception:
        sock.close()
        raise


class PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection whose TCP socket is pinned to one approved DNS result."""

    def __init__(self, host, port, address_info, timeout=10.0):
        self._address_info = address_info
        super().__init__(host, port, timeout=timeout)

    def connect(self):
        self.sock = connect_to_address(self._address_info, self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a resolved IP while validating the certificate."""

    def __init__(self, host, port, address_info, timeout=10.0, context=None):
        self._address_info = address_info
        self._tls_context = context or ssl.create_default_context()
        self._deadline: float | None = None
        super().__init__(host, port, timeout=timeout, context=self._tls_context)

    def connect(self):
        # Raw TCP first, then TLS wrap: certificate validation still uses the
        # real hostname (SNI) while the transport stays pinned.
        before = time.perf_counter_ns()
        raw_socket = connect_to_address(self._address_info, self.timeout)
        self.tcp_seconds = (time.perf_counter_ns() - before) / 1e9
        tls_socket = None
        try:
            tls_socket = self._tls_context.wrap_socket(
                raw_socket,
                server_hostname=self.host,
                do_handshake_on_connect=False,
            )
            deadline = self._deadline
            if deadline is None:
                timeout = self.timeout if self.timeout is not None else 10.0
                deadline = time.monotonic() + timeout
            _deadline_tls_handshake(tls_socket, deadline)
            self.sock = tls_socket
        except Exception:
            if tls_socket is not None:
                tls_socket.close()
            raw_socket.close()
            self.sock = None
            raise


def _remaining_timeout(deadline):
    """Return the remaining operation budget or raise when exhausted."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Operation deadline exceeded")
    return remaining


def _deadline_tls_handshake(sock: ssl.SSLSocket, deadline: float) -> None:
    """Complete TLS negotiation without allowing repeated reads to reset time."""
    sock.setblocking(False)
    while True:
        remaining = _remaining_timeout(deadline)
        try:
            sock.do_handshake()
            break
        except ssl.SSLWantReadError:
            readable, _, _ = select.select([sock], [], [], remaining)
            if not readable:
                raise TimeoutError("Operation deadline exceeded") from None
        except ssl.SSLWantWriteError:
            _, writable, _ = select.select([], [sock], [], remaining)
            if not writable:
                raise TimeoutError("Operation deadline exceeded") from None
    sock.settimeout(_remaining_timeout(deadline))


class _DeadlineReader:
    """Small socket reader that renews its timeout against one deadline.

    ``socket.makefile()`` can perform multiple underlying reads inside one
    ``readline()`` or ``read()`` call. A timeout set once on that buffered
    reader therefore acts as an inactivity timeout. This reader uses recv
    directly and recomputes the remaining budget before each blocking read.
    """

    def __init__(self, sock: socket.socket, deadline: float):
        self._sock = sock
        self._deadline = deadline
        self._buffer = bytearray()
        self._closed = False

    def _receive(self) -> bool:
        if self._closed:
            raise ValueError("I/O operation on closed response stream")
        self._sock.settimeout(_remaining_timeout(self._deadline))
        try:
            chunk = self._sock.recv(8192)
        except socket.timeout as error:
            if time.monotonic() >= self._deadline:
                raise TimeoutError("Operation deadline exceeded") from error
            raise
        if not chunk:
            return False
        self._buffer.extend(chunk)
        return True

    def read(self, size: int = -1) -> bytes:
        _remaining_timeout(self._deadline)
        if size == 0:
            return b""
        if size < 0:
            while self._receive():
                pass
            size = len(self._buffer)
        else:
            while len(self._buffer) < size:
                if not self._receive():
                    break
        result = bytes(self._buffer[:size])
        del self._buffer[:size]
        return result

    def readline(self, size: int = -1) -> bytes:
        _remaining_timeout(self._deadline)
        if size == 0:
            return b""
        while True:
            newline = self._buffer.find(b"\n")
            end = newline + 1 if newline >= 0 else None
            if size >= 0:
                if end is None or end > size:
                    end = size if len(self._buffer) >= size else None
            if end is not None:
                result = bytes(self._buffer[:end])
                del self._buffer[:end]
                return result
            if not self._receive():
                result = bytes(self._buffer)
                self._buffer.clear()
                return result

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._sock.close()

    def flush(self) -> None:
        # HTTPResponse.close() calls flush() on its file-like response stream.
        # The reader has no pending writes to flush.
        return None


class _DeadlineSocket:
    """Socket facade that applies an absolute deadline to HTTP I/O."""

    def __init__(self, sock: socket.socket, deadline: float):
        self._sock = sock
        self._deadline = deadline
        self._reader: _DeadlineReader | None = None

    def _set_remaining_timeout(self) -> None:
        self._sock.settimeout(_remaining_timeout(self._deadline))

    def settimeout(self, _timeout: float | None) -> None:
        # HTTPConnection may set the same timeout before separate writes. Use
        # the absolute deadline instead of allowing each write a fresh budget.
        self._set_remaining_timeout()

    def sendall(self, data, flags: int = 0) -> None:
        self._set_remaining_timeout()
        try:
            self._sock.sendall(data, flags)
        except socket.timeout as error:
            if time.monotonic() >= self._deadline:
                raise TimeoutError("Operation deadline exceeded") from error
            raise

    def makefile(self, mode: str = "r", buffering=None):
        if mode not in ("rb", "r"):
            raise ValueError("HTTP response stream must be opened for reading")
        self._reader = _DeadlineReader(self._sock, self._deadline)
        return self._reader

    def close(self) -> None:
        # HTTPConnection closes a close-delimited connection as soon as it
        # parses the headers. Its response file must retain the socket until
        # the caller closes or finishes reading that response.
        if self._reader is None or self._reader._closed:
            self._sock.close()

    def __getattr__(self, name):
        return getattr(self._sock, name)


def _format_error(error: BaseException | str) -> str:
    """Return a clear, consistent message for a failed check."""
    if isinstance(error, str):
        return error
    message = str(error).strip() or type(error).__name__
    if isinstance(error, ssl.SSLCertVerificationError):
        return f"TLS certificate verification failed: {message}"
    if isinstance(error, ssl.SSLError):
        return f"TLS negotiation failed: {message}"
    if isinstance(error, socket.gaierror):
        return f"DNS resolution failed: {message}"
    if isinstance(error, TimeoutError):
        if message.startswith(
            ("DNS resolution timed out", "Operation deadline exceeded")
        ):
            return message
        return f"Network operation timed out: {message}"
    if isinstance(error, http.client.HTTPException):
        return f"HTTP protocol error: {message}"
    if isinstance(error, OSError):
        return f"Network operation failed: {message}"
    if isinstance(error, ValueError):
        if message == "No approved global destination addresses":
            return (
                "Destination rejected: no approved public addresses "
                "remain after DNS filtering"
            )
        return message
    return f"Check failed: {message}"


def _failure(url, started, error) -> dict:
    """Normalize a failed check into the standard result shape."""
    return {
        "url": url,
        "status_code": None,
        "headers": {},
        "elapsed_seconds": round(time.perf_counter() - started, 4),
        "error": _format_error(error),
    }


def _host_authority(host, port, explicit_port):
    """Build the Host header value, including IPv6 brackets."""
    display_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{display_host}:{port}" if explicit_port is not None else display_host


# --------------------------------------------------------------------------
# Probe: response inspection with limits
# --------------------------------------------------------------------------


class HeaderReader:
    """Charge status and header lines, including interim responses, before parsing."""

    def __init__(self, stream):
        self.stream = stream
        self.remaining = 32768

    def readline(self, size=-1):
        line = self.stream.readline(
            self.remaining + 1 if size < 0 else min(size, self.remaining + 1)
        )
        self.remaining -= len(line)
        if self.remaining < 0:
            raise HTTPException("Header limit exceeded")
        return line

    def close(self):
        self.stream.close()


class LimitedResponse(HTTPResponse):
    # During begin() the stdlib needs only readline and close; restore the
    # socket reader for bodies.
    fp: Any

    def begin(self):
        stream = self.fp
        self.fp = HeaderReader(stream)
        try:
            super().begin()
        finally:
            if self.fp is not None:
                self.fp = stream


class Probe:
    """Per-destination policy carrier: resolution, timings, response subset."""

    response_class = LimitedResponse

    def __init__(self, local: bool = False):
        # local=True switches resolution to the strict loopback policy used
        # for explicitly authorized development-server scans; DNS data is
        # then marked with dns_mode="loopback" instead of public RR records.
        self.local = local
        self.data: dict = {"dns": []}
        self.html: str | None = None
        self.headers: dict[str, str] = {}
        self.set_cookies: list[str] = []

    def resolve(self, host: str, port: int, timeout: float):
        if self.local:
            start = time.monotonic()
            try:
                approved = resolve_loopback(host, port, timeout)
                self.data["dns_mode"] = "loopback"
                return approved
            finally:
                self.data["dns_seconds"] = round(time.monotonic() - start, 4)
        start = time.monotonic()
        try:
            try:
                ips = [str(ipaddress.ip_address(host))]
            except ValueError:
                ips = []
                resolver = dns.resolver.Resolver()
                resolver.cache = None
                for kind in ("A", "AAAA"):
                    left = min(timeout, 4) - (time.monotonic() - start)
                    if left <= 0:
                        raise TimeoutError("DNS timeout") from None
                    answer = resolver.resolve(
                        host + ".",
                        kind,
                        search=False,
                        lifetime=left,
                        raise_on_no_answer=False,
                    )
                    for rr in answer.response.answer:
                        name = rr.rdtype.name
                        if name not in ("CNAME", "A", "AAAA"):
                            continue
                        if len(self.data["dns"]) + len(rr) > 64:
                            raise ValueError("Too many answers") from None
                        for item in rr:
                            value = item.to_text()
                            if name != "CNAME" and not is_approved_public_ip(value):
                                raise ValueError("Unsafe DNS") from None
                            self.data["dns"].append(
                                {
                                    "type": name,
                                    "name": str(rr.name)[:254],
                                    "ttl": rr.ttl,
                                    "value": value[:254],
                                }
                            )
                    if answer.rrset is not None:
                        ips.extend(r.address for r in answer)
            if not ips:
                raise socket.gaierror("No address")
            approved = []
            for value in dict.fromkeys(ips):
                if not is_approved_public_ip(value):
                    raise ValueError("Unsafe address")
                v6 = ipaddress.ip_address(value).version == 6
                approved.append(
                    (
                        socket.AF_INET6 if v6 else socket.AF_INET,
                        socket.SOCK_STREAM,
                        socket.IPPROTO_TCP,
                        "",
                        (value, port, 0, 0) if v6 else (value, port),
                    )
                )
            return approved[:4]
        except dns.exception.Timeout as e:
            raise TimeoutError("DNS timeout") from e
        except dns.exception.DNSException as e:
            raise socket.gaierror("DNS error") from e
        finally:
            self.data["dns_seconds"] = round(time.monotonic() - start, 4)

    def certificate(self, sock: ssl.SSLSocket):
        cert = sock.getpeercert() or {}
        expiry = ssl.cert_time_to_seconds(str(cert["notAfter"]))
        self.data["tls"] = {
            "verified": True,
            "issuer": str(cert.get("issuer", ""))[:240],
            "valid_from": str(cert.get("notBefore", "")),
            "protocol": sock.version(),
            "expires": datetime.fromtimestamp(expiry, UTC).isoformat(),
            "days": int((expiry - time.time()) // 86400),
        }

    def inspect(self, response):
        pairs = response.getheaders()
        if (
            not 200 <= response.status <= 599
            or sum(len(k) + len(v) + 4 for k, v in pairs) > 32768
            or response.headers.defects
        ):
            raise HTTPException("Malformed response")
        for key, value in pairs:
            key = key.lower()
            if key == "set-cookie":
                self.set_cookies.append(value.strip())
            if (
                "\r" in value
                or "\n" in value
                or (
                    key in self.headers
                    and key
                    in (
                        "location",
                        "content-length",
                        "transfer-encoding",
                        "content-type",
                        "content-encoding",
                    )
                )
            ):
                raise HTTPException("Ambiguous headers")
            self.headers[key] = (
                value.strip() if key not in self.headers else "duplicate"
            )
        if "content-length" in self.headers and (
            "transfer-encoding" in self.headers
            or not re.fullmatch("[0-9]{1,16}", self.headers["content-length"])
        ):
            raise HTTPException("Invalid length")
        if self.headers.get("transfer-encoding", "chunked").lower() != "chunked":
            raise HTTPException("Unsupported transfer")
        self.data["response"] = {
            key: self.headers[key][:100]
            for key in (
                "content-type",
                "content-length",
                "content-encoding",
                "cache-control",
            )
            if key in self.headers
        }
        if (
            response.status == 200
            and response.headers.get_content_type() == "text/html"
            and "content-type" in self.headers
            and self.headers.get("content-encoding", "identity").lower() == "identity"
        ):
            tick = time.perf_counter()
            body = response.read(LIMIT + 1)
            self.data["sample_seconds"] = round(time.perf_counter() - tick, 5)
            self.data["sample_bytes"] = min(len(body), LIMIT)
            if (
                len(body) < int(self.headers.get("content-length", "0"))
                and len(body) <= LIMIT
            ):
                raise HTTPException("Short body")
            self.data["truncated"] = len(body) > LIMIT
            self.html = body[:LIMIT].decode("utf8", "replace")


# --------------------------------------------------------------------------
# Target validation (policy-aware normalization before any I/O)
# --------------------------------------------------------------------------


def target(url: str, allow_local: bool = False) -> str:
    """Validate *url* against the active policy and return its normalized form.

    Without ``allow_local`` the strict public grammar applies (standard
    ports only, no query strings, no fragments, public addresses only).
    With ``allow_local`` a loopback URL uses the local grammar instead
    (custom ports and queries allowed, loopback hosts only).
    """
    if (
        not isinstance(url, str)
        or not url
        or unicodedata.normalize("NFKC", url) != url
        or not url.isprintable()
    ):
        raise ValueError("Invalid public URL")
    if allow_local and is_loopback_url(url):
        return validate_local_url(url)
    if not validate_url(url) or "#" in url or "?" in url:
        raise ValueError("Invalid public URL")
    u = urlsplit(url)
    host = (u.hostname or "").removesuffix(".")
    if (
        u.port not in (None, 443 if u.scheme == "https" else 80)
        or "%" in host
        or not re.fullmatch(r"(?:\[[^\]]+\]|[^:\[\]]+)(?::(?:80|443))?", u.netloc)
    ):
        raise ValueError("Invalid authority")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        host = idna.encode(host, strict=True).decode()
        if (
            "." not in host
            or host.endswith((".local", ".localhost", ".internal", ".localdomain"))
            or re.fullmatch(r"(?:0x[\da-f]+|\d+)", host.split(".")[-1])
            or "[" in u.netloc
        ):
            raise ValueError("Invalid domain") from None
    else:
        if not is_approved_public_ip(host):
            raise ValueError("Nonpublic address")
        host = f"[{ip}]" if ip.version == 6 else str(ip)
    path = u.path or "/"
    if (
        not re.fullmatch(r"/[a-zA-Z0-9_~./%+-]*", path)
        or "//" in path
        or re.search(r"%(?![0-9a-fA-F]{2})|%(?:2f|5c|25|3f|23)", path, re.IGNORECASE)
        or not unquote(path, errors="strict").isprintable()
        or set(unquote(path).split("/")) & {".", ".."}
    ):
        raise ValueError("Invalid path")
    normalized = f"{u.scheme}://{host}{path}"
    if len(normalized) > MAX_URL_LENGTH:
        raise ValueError("URL too long")
    return normalized


# --------------------------------------------------------------------------
# Single-request check
# --------------------------------------------------------------------------


def check_url(
    url: str, timeout: float = 10.0, *, probe=None, allow_local: bool = False
) -> dict:
    """Send a GET request to *url* while pinning the socket to an approved address.

    Redirects are never followed — the caller sees the redirect status and
    decides. Only response metadata (status, headers, timings, and for HTML
    a bounded sample) is recorded; the body of non-HTML responses is not
    read. Environment proxy variables are ignored by design.

    Args:
        url: Candidate URL to validate and request.
        timeout: Positive, finite best-effort total time budget in seconds.
        probe: Optional :class:`Probe` that carries the destination policy
            (local vs public) and records timings/DNS/TLS data.
        allow_local: Explicit opt-in for loopback targets. Only consulted
            when no probe is supplied; never inferred from the URL.

    Returns:
        A dict with ``url``, ``status_code``, ``headers``,
        ``elapsed_seconds`` and ``error`` (``None`` on success).
    """
    started = time.perf_counter()

    try:
        timeout = _validate_timeout(timeout)
    except ValueError as error:
        return _failure(url, started, error)

    deadline = time.monotonic() + timeout

    if not validate_url(url):
        return _failure(url, started, "Invalid HTTP/HTTPS URL")

    try:
        parsed = urlsplit(url)
        host = normalize_hostname(parsed.hostname)
        explicit_port = parsed.port
    except ValueError as error:
        return _failure(url, started, error)

    if not host:
        return _failure(url, started, "Invalid HTTP/HTTPS URL: missing hostname")
    if parsed.username is not None or parsed.password is not None:
        return _failure(url, started, "Credentials embedded in URLs are not supported")
    if explicit_port == 0:
        return _failure(url, started, "Port 0 is not a valid HTTP destination")

    scheme = parsed.scheme.lower()
    port = (
        explicit_port
        if explicit_port is not None
        else (443 if scheme == "https" else 80)
    )

    # Loopback without the explicit opt-in fails here with an actionable
    # message. When a probe is supplied it carries the destination policy
    # itself, so this guard only applies to direct calls without a probe.
    if probe is None and not allow_local and is_loopback_host(host):
        return _failure(
            url,
            started,
            "Loopback destination rejected — pass --allow-local (CLI flag) "
            "to assess local development servers",
        )

    try:
        if probe is not None:
            resolver = probe.resolve
        elif allow_local and is_loopback_host(host):
            resolver = resolve_loopback
        else:
            resolver = resolve_public_host
        approved_addresses = resolver(host, port, timeout=_remaining_timeout(deadline))
    except (OSError, ValueError) as error:
        return _failure(url, started, error)

    request_target = parsed.path or "/"
    if parsed.query:
        request_target += "?" + parsed.query

    headers = {
        "User-Agent": USER_AGENT,
        "Host": _host_authority(host, port, explicit_port),
        "Connection": "close",
    }

    tls_context = ssl.create_default_context() if scheme == "https" else None
    last_connect_error = None

    connection: PinnedHTTPSConnection | PinnedHTTPConnection
    for address_info in approved_addresses:
        try:
            remaining = _remaining_timeout(deadline)
        except TimeoutError as error:
            return _failure(url, started, error)

        if scheme == "https":
            connection = PinnedHTTPSConnection(
                host, port, address_info, timeout=remaining, context=tls_context
            )
            connection._deadline = deadline
        else:
            connection = PinnedHTTPConnection(
                host, port, address_info, timeout=remaining
            )

        if probe:
            connection.response_class = probe.response_class
        try:
            tick = time.perf_counter_ns()
            connection.connect()
            if probe:
                elapsed = (time.perf_counter_ns() - tick) / 1e9
                tcp = getattr(connection, "tcp_seconds", elapsed)
                probe.data["tcp_seconds"] = round(tcp, 5)
                if tls_context:
                    probe.data["tls_seconds"] = round(elapsed - tcp, 5)
            if probe and tls_context:
                probe.certificate(connection.sock)
            # Keep HTTP writes and every response read tied to the original
            # deadline. In particular, getresponse() reads headers before it
            # returns, so the socket must be wrapped before request().
            connection.sock = _DeadlineSocket(connection.sock, deadline)
        except ssl.SSLError as error:
            connection.close()
            return _failure(url, started, error)
        except (KeyError, ValueError, OverflowError):
            connection.close()
            return _failure(url, started, "TLS certificate metadata unavailable")
        except (OSError, http.client.HTTPException) as error:
            last_connect_error = error
            connection.close()
            continue

        try:
            remaining = _remaining_timeout(deadline)
            connection.sock.settimeout(remaining)

            tick = time.perf_counter_ns()
            connection.request("GET", request_target, headers=headers)

            remaining = _remaining_timeout(deadline)
            connection.sock.settimeout(remaining)

            response = connection.getresponse()
            try:
                _remaining_timeout(deadline)
                if probe:
                    probe.data["request_to_headers_seconds"] = round(
                        (time.perf_counter_ns() - tick) / 1e9, 5
                    )
                    probe.inspect(response)
                    _remaining_timeout(deadline)
                return {
                    "url": url,
                    "status_code": response.status,
                    "headers": dict(response.getheaders()),
                    "elapsed_seconds": round(time.perf_counter() - started, 4),
                    "error": None,
                }
            finally:
                response.close()
        except (OSError, ValueError, http.client.HTTPException) as error:
            return _failure(url, started, error)
        finally:
            connection.close()

    return _failure(
        url,
        started,
        last_connect_error or OSError("All approved destinations failed to connect"),
    )


__all__ = [
    "LOOPBACK_NAMES",
    "LIMIT",
    "Probe",
    "USER_AGENT",
    "check_url",
    "is_approved_public_ip",
    "is_loopback_host",
    "is_loopback_ip",
    "is_loopback_url",
    "normalize_hostname",
    "resolve_loopback",
    "resolve_public_host",
    "same_origin",
    "target",
    "validate_local_url",
    "validate_url",
]
