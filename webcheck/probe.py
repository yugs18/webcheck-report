"""Strict assessment policy. No system fallback, search domains or shared cache."""

import ipaddress
import re
import socket
import ssl
import time
import unicodedata
from datetime import UTC, datetime
from http.client import HTTPException, HTTPResponse
from typing import Any
from urllib.parse import unquote, urlsplit

import dns.exception
import dns.resolver
import idna

from .http_client import is_approved_public_ip, resolve_loopback
from .local_target import is_loopback_url, validate_local_url
from .url_validator import validate_url

LIMIT = 131072


def target(url: str, allow_local: bool = False) -> str:
    if (
        not isinstance(url, str)
        or not url
        or unicodedata.normalize("NFKC", url) != url
        or not url.isprintable()
    ):
        raise ValueError("Invalid public URL")
    # Explicit loopback opt-in: the local grammar allows custom ports and
    # query strings but only for approved loopback destinations. Without the
    # flag the public grammar below applies unchanged.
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
    if len(normalized) > 2048:
        raise ValueError("URL too long")
    return normalized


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
    # During begin() the stdlib needs only readline and close; restore the socket reader for bodies.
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
    response_class = LimitedResponse

    def __init__(self, local: bool = False):
        # local=True switches resolution to the strict loopback policy used
        # for explicitly authorized development-server scans; DNS data is
        # then marked with dns_mode="loopback" instead of public RR records.
        self.local = local
        self.data: dict = {"dns": []}
        self.html: str | None = None
        self.headers: dict[str, str] = {}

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
