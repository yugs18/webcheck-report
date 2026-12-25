import http.server
import ipaddress
import socket
import ssl
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from webcheck.network import (  # type: ignore  #type: ignore
    LIMIT,
    PinnedHTTPConnection,
    PinnedHTTPSConnection,
    Probe,
    _remaining_timeout,
    check_url,
    connect_to_address,
    is_approved_public_ip,
    normalize_hostname,  # type: ignore
    resolve_public_host,
    validate_url,  # type: ignore
)
from webcheck.scanner import assess

# --- migrated from test_url_validator.py ---

"""Tests for basic HTTP and HTTPS URL syntax validation."""


class TestValidateUrl(unittest.TestCase):
    """Cover accepted URL forms and inputs that should be rejected."""

    def test_accepts_https_url(self):
        """HTTPS URLs with a hostname are valid input."""
        self.assertTrue(validate_url("https://example.com"))

    def test_accepts_http_url_with_path(self):
        """A path after a valid HTTP authority does not invalidate the URL."""
        self.assertTrue(validate_url("http://example.com/path"))

    def test_rejects_unsupported_scheme(self):
        """Non-web schemes such as FTP are outside this checker's scope."""
        self.assertFalse(validate_url("ftp://example.com"))

    def test_rejects_missing_scheme(self):
        """A bare hostname is not a complete HTTP(S) URL."""
        self.assertFalse(validate_url("example.com"))

    def test_rejects_missing_hostname(self):
        """A scheme and path without a hostname must be rejected."""
        self.assertFalse(validate_url("https:///misssing-host"))

    def test_structurally_valid_loopback_url(self):
        """Syntax validation allows loopback; the network-safety check blocks it."""
        self.assertTrue(validate_url("https://127.0.0.1"))


if __name__ == "__main__":
    unittest.main()

# --- migrated from test_hostname_policy.py ---


class TestHostnamePolicy(unittest.TestCase):
    def test_ascii_hostname_is_lowercased(self):
        self.assertEqual(
            normalize_hostname("Example.COM"),
            "example.com",
        )

    def test_unicode_hostname_becomes_ascii_idna(self):
        self.assertEqual(
            normalize_hostname("bücher.example"),
            "xn--bcher-kva.example",
        )

    def test_trailing_dot_is_preserved(self):
        self.assertEqual(
            normalize_hostname("example.com."),
            "example.com.",
        )

    def test_invalid_idna_hostname_is_rejected(self):
        with self.assertRaises(ValueError):
            normalize_hostname("bad host.example")

    def test_ip_literals_are_not_misclassified_as_idn(self):
        self.assertEqual(
            normalize_hostname("127.0.0.1"),
            "127.0.0.1",
        )
        self.assertEqual(
            normalize_hostname("2001:db8::1"),
            "2001:db8::1",
        )


if __name__ == "__main__":
    unittest.main()

# --- migrated from test_network_safety.py ---

"""Tests for the public-IP safety policy used during DNS validation.

These tests verify that non-public DNS records are filtered out, and that the
resolver rejects a result set when no approved public address remains.
"""


# A known public IPv4 address used to simulate a valid global destination.
PUBLIC = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443))
# A local loopback address used to simulate a prohibited private destination.
LOOPBACK = (
    socket.AF_INET,
    socket.SOCK_STREAM,
    socket.IPPROTO_TCP,
    "",
    ("127.0.0.1", 443),
)


class TestAddressFiltering(unittest.TestCase):
    @patch("webcheck.network.socket.getaddrinfo")
    def test_filters_loopback_from_mixed_answers(self, mock_dns):
        """Mixed DNS answers should be reduced to public addresses only."""
        mock_dns.return_value = [PUBLIC, LOOPBACK]
        self.assertEqual(resolve_public_host("example.test", 443), [PUBLIC])

    @patch("webcheck.network.socket.getaddrinfo")
    def test_all_prohibited_raises(self, mock_dns):
        """If every resolved address is non-public, the host must be rejected."""
        mock_dns.return_value = [LOOPBACK]
        with self.assertRaises(ValueError):
            resolve_public_host("example.test", 443)

    @patch("webcheck.network.socket.getaddrinfo")
    def test_empty_results_raise(self, mock_dns):
        """An empty DNS answer means no usable destination was found."""
        mock_dns.return_value = []
        with self.assertRaises(OSError):
            resolve_public_host("example.test", 443)

    @patch("webcheck.network.socket.getaddrinfo")
    def test_dns_error_propagates(self, mock_dns):
        """Underlying DNS failures should remain visible to the caller."""
        mock_dns.side_effect = socket.gaierror("DNS failed")
        with self.assertRaises(socket.gaierror):
            resolve_public_host("example.test", 443)

    def test_dns_resolution_has_a_bounded_caller_wait(self):
        entered = threading.Event()
        release = threading.Event()
        worker_finished = threading.Event()

        def slow_resolver(*args, **kwargs):
            entered.set()
            release.wait(2.0)
            worker_finished.set()
            return [PUBLIC]

        try:
            with patch(
                "webcheck.network.socket.getaddrinfo",
                side_effect=slow_resolver,
            ):
                with self.assertRaisesRegex(TimeoutError, "DNS resolution timed out"):
                    resolve_public_host("slow.example.test", 443, timeout=0.05)
            self.assertTrue(entered.wait(0.5), "Resolver worker did not start")
        finally:
            # Release the daemon resolver worker so it cannot affect later tests.
            release.set()

        self.assertTrue(worker_finished.wait(0.5), "Resolver worker did not exit")

    def test_mapped_loopback_is_rejected_by_policy(self):
        self.assertFalse(is_approved_public_ip("::ffff:127.0.0.1"))

    def test_mapped_public_ipv4_uses_embedded_ipv4_policy(self):
        self.assertEqual(
            is_approved_public_ip("::ffff:8.8.8.8"),
            is_approved_public_ip("8.8.8.8"),
        )

    def test_multicast_and_scoped_global_addresses_are_rejected(self):
        for value in (
            "224.0.0.1",  # IPv4 multicast can still be is_global
            "ff02::1",  # IPv6 multicast
            "2001:4860::8888%eth0",  # scoped global IPv6 literal
            "::ffff:224.0.0.1",  # IPv4-mapped multicast
        ):
            with self.subTest(address=value):
                self.assertFalse(is_approved_public_ip(value))

        # A non-zero sockaddr scope ID must also be rejected, even if the
        # printable address has no percent/zone suffix and is otherwise global.
        scoped_sockaddr = (
            socket.AF_INET6,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            ("2001:4860:4860::8888", 443, 0, 7),
        )
        with patch(
            "webcheck.network.socket.getaddrinfo",
            return_value=[scoped_sockaddr],
        ):
            with self.assertRaises(ValueError):
                resolve_public_host("example.test", 443)


class TestIPAddressEdgeCases(unittest.TestCase):
    def test_non_global_addresses_are_not_global(self):
        addresses = [
            # IPv4 loopback and private ranges
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            # IPv4 link-local and reserved
            "169.254.1.1",
            "240.0.0.1",
            # IPv6 loopback, unique-local and link-local
            "::1",
            "fc00::1",
            "fe80::1",
            # Documentation-only IPv6 range
            "2001:db8::1",
            # IPv4-mapped IPv6 loopback
            "::ffff:127.0.0.1",
            # Scoped IPv6 link-local address
            "fe80::1%eth0",
        ]

        for value in addresses:
            with self.subTest(address=value):
                address = ipaddress.ip_address(value)
                self.assertFalse(
                    address.is_global,
                    f"{value} unexpectedly classified as global",
                )

    def make_dns_result(self, value, port=443):
        address = ipaddress.ip_address(value)

        if address.version == 4:
            family = socket.AF_INET
            sockaddr = (value, port)
        else:
            family = socket.AF_INET6

            # Preserve the IPv6 scope identifier when present.
            scope_id = 0
            if "%" in value:
                value, scope = value.split("%", 1)
                scope_id = socket.if_nametoindex(scope) if scope else 0

            sockaddr = (value, port, 0, scope_id)

        return (
            family,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            sockaddr,
        )

    @patch("webcheck.network.socket.getaddrinfo")
    def test_dns_filter_rejects_non_global_edge_cases(self, getaddrinfo):
        addresses = [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.1.1",
            "240.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
        ]

        for value in addresses:
            with self.subTest(address=value):
                getaddrinfo.return_value = [self.make_dns_result(value)]

                with self.assertRaises(ValueError):
                    resolve_public_host("example.test", 443)

    @patch("webcheck.network.socket.getaddrinfo")
    def test_mixed_dns_answers_keep_only_global_candidates(self, getaddrinfo):
        unsafe = self.make_dns_result("127.0.0.1")
        public_v4 = self.make_dns_result("8.8.8.8")
        public_v6 = self.make_dns_result("2001:4860:4860::8888")

        getaddrinfo.return_value = [
            unsafe,
            public_v4,
            public_v6,
        ]

        result = resolve_public_host("example.test", 443)

        self.assertEqual(
            {item[4][0] for item in result},
            {"8.8.8.8", "2001:4860:4860::8888"},
        )

    def test_ipv4_mapped_loopback_is_rejected(self):
        mapped_loopback = ipaddress.ip_address("::ffff:127.0.0.1")

        self.assertFalse(mapped_loopback.is_global)

    def test_ipv4_mapped_public_address_classification(self):
        mapped_public = ipaddress.ip_address("::ffff:8.8.8.8")
        ipv4_address = ipaddress.ip_address("8.8.8.8")

        self.assertEqual(
            mapped_public.is_global,
            ipv4_address.is_global,
        )

    def test_scoped_ipv6_link_local_is_not_global(self):
        address = ipaddress.ip_address("fe80::1%eth0")

        self.assertFalse(address.is_global)
        self.assertTrue(address.is_link_local)

    def test_scoped_ipv6_loopback_is_not_global(self):
        address = ipaddress.ip_address("::1%lo")

        self.assertFalse(address.is_global)
        self.assertTrue(address.is_loopback)


if __name__ == "__main__":
    unittest.main()

# --- migrated from test_http_client.py ---

"""Tests for the pinned socket HTTP client.

These tests focus on the behavior that matters for the reachability checker:
connection pinning, correct request construction, and preserving redirect
responses instead of silently following them.
"""


# A public IPv4 address used as a fixed, known-good socket target across tests.
PUBLIC_HTTP = (
    socket.AF_INET,
    socket.SOCK_STREAM,
    socket.IPPROTO_TCP,
    "",
    ("8.8.8.8", 80),
)
SECOND_PUBLIC_HTTP = (
    socket.AF_INET,
    socket.SOCK_STREAM,
    socket.IPPROTO_TCP,
    "",
    ("1.1.1.1", 80),
)


class TestPinnedConnection(unittest.TestCase):
    @patch("webcheck.network.socket.socket")
    def test_connect_to_address_uses_exact_sockaddr(self, socket_factory):
        """Ensure the TCP socket connects to the exact approved sockaddr tuple."""
        fake_socket = Mock()
        socket_factory.return_value = fake_socket

        result = connect_to_address(PUBLIC_HTTP, timeout=3.0)

        # The socket factory should receive the exact family/type/protocol tuple
        # from the DNS result; we deliberately avoid any extra resolution step.
        socket_factory.assert_called_once_with(
            PUBLIC_HTTP[0], PUBLIC_HTTP[1], PUBLIC_HTTP[2]
        )
        fake_socket.settimeout.assert_called_once_with(3.0)
        fake_socket.connect.assert_called_once_with(PUBLIC_HTTP[4])
        self.assertIs(result, fake_socket)

    @patch("webcheck.network.connect_to_address")
    def test_https_wraps_socket_using_original_hostname(self, connect_mock):
        """TLS should validate using the original host name, not the IP literal."""
        raw_socket = Mock()
        tls_socket = Mock()
        connect_mock.return_value = raw_socket
        context = Mock()
        context.wrap_socket.return_value = tls_socket

        connection = PinnedHTTPSConnection(
            "example.test", 443, PUBLIC_HTTP, timeout=2.0, context=context
        )
        connection.connect()

        # The transport stays pinned to the approved resolved IP while the TLS
        # handshake still uses the actual hostname for SNI and certificate checks.
        connect_mock.assert_called_once_with(PUBLIC_HTTP, 2.0)
        context.wrap_socket.assert_called_once_with(
            raw_socket,
            server_hostname="example.test",
            do_handshake_on_connect=False,
        )
        tls_socket.setblocking.assert_called_once_with(False)
        tls_socket.do_handshake.assert_called_once_with()
        self.assertIs(connection.sock, tls_socket)
        connection.close()

    @patch("webcheck.network.socket.socket")
    def test_socket_closes_when_tcp_convert_fails(self, socket_factory):
        fake_socket = Mock()
        fake_socket.connect.side_effect = OSError("Connection failed")
        socket_factory.return_value = fake_socket

        with self.assertRaises(OSError):
            connect_to_address(PUBLIC_HTTP, timeout=1.0)

        fake_socket.settimeout.assert_called_once_with(1.0)
        fake_socket.connect.assert_called_once_with(PUBLIC_HTTP[4])
        fake_socket.close.assert_called_once_with()

    @patch("webcheck.network.connect_to_address")
    def test_raw_socket_closes_when_tls_wrapping_fails(self, connect_mock):
        raw_socket = Mock()
        connect_mock.return_value = raw_socket

        context = Mock()
        context.wrap_socket.side_effect = ssl.SSLError("Simulated TLS failure")

        connection = PinnedHTTPSConnection(
            "example.test",
            443,
            PUBLIC_HTTP,
            timeout=2.0,
            context=context,
        )

        with self.assertRaises(ssl.SSLError):
            connection.connect()

        raw_socket.close.assert_called_once_with()
        self.assertIsNone(connection.sock)


class TestCheckURL(unittest.TestCase):
    @patch("webcheck.network.resolve_public_host", return_value=[PUBLIC_HTTP])
    @patch("webcheck.network.PinnedHTTPConnection")
    def test_request_uses_pinned_connection_and_origin_form_target(
        self, connection_class, resolver
    ):
        """Check that the request is sent with the pinned socket and correct path."""
        connection = connection_class.return_value
        response = SimpleNamespace(
            status=200,
            getheaders=lambda: [("Content-Type", "text/plain")],
            close=Mock(),
        )
        connection.getresponse.return_value = response

        result = check_url("http://example.test/path?q=1")

        # The host must be checked against an approved public address list before
        # the request is attempted.
        resolver.assert_called_once()
        resolver_args, resolver_kwargs = resolver.call_args
        self.assertEqual(resolver_args, ("example.test", 80))
        self.assertGreater(resolver_kwargs["timeout"], 0)
        self.assertLessEqual(resolver_kwargs["timeout"], 10.0)
        connection_class.assert_called_once()

        args, kwargs = connection_class.call_args

        self.assertEqual(args[0], "example.test")
        self.assertEqual(args[1], 80)
        self.assertEqual(args[2], PUBLIC_HTTP)

        self.assertGreater(kwargs["timeout"], 0)
        self.assertLessEqual(kwargs["timeout"], 10.0)

        connection.connect.assert_called_once_with()
        connection.request.assert_called_once_with(
            "GET",
            "/path?q=1",
            headers={
                "User-Agent": "WebCheckReport/1.0",
                "Host": "example.test",
                "Connection": "close",
            },
        )
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["headers"]["Content-Type"], "text/plain")
        self.assertIsNone(result["error"])
        connection.close.assert_called_once_with()

    @patch("webcheck.network.resolve_public_host", return_value=[PUBLIC_HTTP])
    @patch("webcheck.network.PinnedHTTPConnection")
    def test_redirect_is_reported_but_not_followed(self, connection_class, resolver):
        """Check that the request is sent with the pinned socket and correct path."""
        connection = connection_class.return_value
        response = SimpleNamespace(
            status=302,
            getheaders=lambda: [("Location", "http://127.0.0.1/admin")],
            close=Mock(),
        )
        connection.getresponse.return_value = response

        result = check_url("http://example.test/")

        # The host must be checked against an approved public address list before
        # the request is attempted.
        resolver.assert_called_once()
        resolver_args, resolver_kwargs = resolver.call_args
        self.assertEqual(resolver_args, ("example.test", 80))
        self.assertGreater(resolver_kwargs["timeout"], 0)
        self.assertLessEqual(resolver_kwargs["timeout"], 10.0)
        connection_class.assert_called_once()

        args, kwargs = connection_class.call_args

        self.assertEqual(args[0], "example.test")
        self.assertEqual(args[1], 80)
        self.assertEqual(args[2], PUBLIC_HTTP)

        self.assertGreater(kwargs["timeout"], 0)
        self.assertLessEqual(kwargs["timeout"], 10.0)

        connection.connect.assert_called_once_with()
        connection.request.assert_called_once_with(
            "GET",
            "/",
            headers={
                "User-Agent": "WebCheckReport/1.0",
                "Host": "example.test",
                "Connection": "close",
            },
        )
        self.assertEqual(result["status_code"], 302)
        self.assertEqual(result["headers"]["Location"], "http://127.0.0.1/admin")
        self.assertIsNone(result["error"])
        connection.close.assert_called_once_with()

    @patch("webcheck.network.resolve_public_host", return_value=[PUBLIC_HTTP])
    @patch("webcheck.network.PinnedHTTPConnection")
    def test_redirect_is_returned_not_followed(self, connection_class, resolver):
        """Ensure redirects remain visible instead of being silently followed."""
        connection = connection_class.return_value
        response = SimpleNamespace(
            status=302,
            getheaders=lambda: [("Location", "http://other.example/")],
            close=Mock(),
        )
        connection.getresponse.return_value = response

        result = check_url("http://example.test/")

        # A redirect is still a legitimate server response; the check should show
        # it as a 3xx instead of treating it as a normal page fetch.
        self.assertEqual(result["status_code"], 302)
        self.assertEqual(result["headers"]["Location"], "http://other.example/")
        connection.request.assert_called_once()

    @patch("webcheck.network.resolve_public_host")
    @patch("webcheck.network.PinnedHTTPConnection")
    def test_retries_next_cantidate_after_connection_failure(
        self, connection_class, resolver
    ):
        resolver.return_value = [PUBLIC_HTTP, SECOND_PUBLIC_HTTP]

        first_connection = Mock()
        first_connection.connect.side_effect = OSError("Connection failed")

        second_connection = Mock()

        response = Mock()
        response.status = 200
        response.getheaders.return_value = [
            ("Content-Type", "text/plain"),
        ]
        response.close = Mock()

        second_connection.getresponse.return_value = response

        connection_class.side_effect = [first_connection, second_connection]

        result = check_url("http://example.test/")

        self.assertEqual(result["status_code"], 200)
        self.assertIsNone(result["error"])

        self.assertEqual(connection_class.call_count, 2)
        first_connection.close.assert_called_once_with()
        second_connection.connect.assert_called_once_with()
        second_connection.close.assert_called_once_with()

    @patch("webcheck.network.resolve_public_host")
    @patch("webcheck.network.PinnedHTTPConnection")
    def test_unicode_hostname_uses_idna_for_dns_and_host_header(
        self, connection_class, resolver
    ):
        resolver.return_value = [PUBLIC_HTTP]

        response = Mock()
        response.status = 200
        response.getheaders.return_value = [
            ("Content-Type", "text/plain"),
        ]
        response.close = Mock()

        connection = Mock()
        connection.getresponse.return_value = response
        connection_class.return_value = connection

        result = check_url("http://bücher.example/path?q=1")

        self.assertEqual(result["status_code"], 200)
        resolver.assert_called_once()
        resolver_args, resolver_kwargs = resolver.call_args
        self.assertEqual(resolver_args, ("xn--bcher-kva.example", 80))
        self.assertGreater(resolver_kwargs["timeout"], 0)
        self.assertLessEqual(resolver_kwargs["timeout"], 10.0)

        request_args, request_kwargs = connection.request.call_args
        self.assertEqual(request_args[0], "GET")
        self.assertEqual(request_args[1], "/path?q=1")
        self.assertEqual(
            request_kwargs["headers"]["Host"],
            "xn--bcher-kva.example",
        )

    @patch("webcheck.network.resolve_public_host")
    def test_check_url_rejects_invalid_timeout_values(self, resolver):
        for invalid_timeout in (
            0,
            -1,
            float("nan"),
            float("inf"),
            -float("inf"),
            True,
            "10",
            301,
            10**1000,
        ):
            with self.subTest(timeout=invalid_timeout):
                result = check_url("http://example.test", timeout=invalid_timeout)  # type: ignore
                self.assertIsNone(result["status_code"])
                self.assertIn("finite positive", result["error"] or "")
        resolver.assert_not_called()

    @patch("webcheck.network.time.monotonic")
    @patch("webcheck.network.resolve_public_host")
    @patch("webcheck.network.PinnedHTTPConnection")
    def test_deadline_prevents_retry_after_budget_expires(
        self, connection_class, resolver, monotonic
    ):
        resolver.return_value = [PUBLIC_HTTP, SECOND_PUBLIC_HTTP]

        # Deadline starts at 110. First attempt begins at 100.
        # The next attempt would begin after the budget has expired.
        monotonic.side_effect = [100.0, 100.0, 100.0, 111.0]

        first_connection = Mock()
        first_connection.connect.side_effect = OSError("Connection failed")
        connection_class.return_value = first_connection

        result = check_url("http://example.test/", timeout=10.0)

        self.assertIsNone(result["status_code"])
        self.assertIn("deadline exceeded", (result["error"] or "").lower())
        self.assertEqual(connection_class.call_count, 1)
        first_connection.close.assert_called_once_with()

    def test_response_after_deadline(self):
        clock = [100.0]

        with patch(
            "webcheck.network.socket.getaddrinfo",
            return_value=[PUBLIC_HTTP],
        ):
            with patch("webcheck.network.PinnedHTTPConnection") as connection_class:
                connection = connection_class.return_value
                response = connection.getresponse.return_value

                response.status = 200
                response.getheaders.return_value = []

                def fake_monotonic():
                    return clock[0]

                def return_late_response():
                    clock[0] = 111.0  # Deadline is 110.0
                    return response

                connection.getresponse.side_effect = return_late_response

                with patch(
                    "webcheck.network.time.monotonic",
                    side_effect=fake_monotonic,
                ):
                    result = check_url("http://example.test")

        self.assertIsNone(result["status_code"])
        self.assertIn(
            "Operation deadline exceeded",
            result["error"] or "",
        )
        connection.close.assert_called_once()
        response.close.assert_called_once()

    def test_remaining_timeout_decreases(self):
        with patch(
            "webcheck.network.time.monotonic",
            return_value=103.0,
        ):
            self.assertEqual(_remaining_timeout(110.0), 7.0)

    def test_remaining_timeout_rejects_exhausted_deadline(self):
        with patch(
            "webcheck.network.time.monotonic",
            return_value=110.0,
        ):
            with self.assertRaisesRegex(TimeoutError, "Operation deadline exceeded"):
                _remaining_timeout(110.0)

    @patch(
        "webcheck.network.time.perf_counter",
        side_effect=[10.0, 10.375],
    )
    @patch(
        "webcheck.network.resolve_public_host",
        return_value=[PUBLIC_HTTP],
    )
    @patch("webcheck.network.PinnedHTTPConnection")
    def test_elapsed_seconds_records_successful_check_duration(
        self, connection_class, resolver, clock
    ):
        response = SimpleNamespace(
            status=200,
            getheaders=lambda: [("Content-Type", "text/plain")],
            close=Mock(),
        )
        connection_class.return_value.getresponse.return_value = response

        result = check_url("http://example.test/")

        self.assertEqual(result["status_code"], 200)
        self.assertIsNone(result["error"])
        self.assertEqual(result["elapsed_seconds"], 0.375)

    @patch(
        "webcheck.network.time.perf_counter",
        side_effect=[20.0, 20.125],
    )
    @patch(
        "webcheck.network.resolve_public_host",
        side_effect=OSError("Simulated DNS failure"),
    )
    def test_elapsed_seconds_records_failed_check_duration(self, resolver, clock):
        result = check_url("http://example.test/")

        self.assertIsNone(result["status_code"])
        self.assertEqual(
            result["error"], "Network operation failed: Simulated DNS failure"
        )
        self.assertEqual(result["elapsed_seconds"], 0.125)

    @patch(
        "webcheck.network.resolve_public_host",
        return_value=[PUBLIC_HTTP],
    )
    @patch("webcheck.network.PinnedHTTPConnection")
    def test_http_statuses_follow_stable_result_contract(
        self, connection_class, resolver
    ):
        expected_fields = {
            "url",
            "status_code",
            "headers",
            "elapsed_seconds",
            "error",
        }

        for status in (200, 302, 404, 500, 503):
            with self.subTest(status=status):
                response_headers = (
                    [("Location", "https://example.test/next")]
                    if status == 302
                    else [("Content-Type", "text/plain")]
                )

                response = SimpleNamespace(
                    status=status,
                    getheaders=lambda values=response_headers: values,
                    close=Mock(),
                )

                connection = Mock()
                connection.getresponse.return_value = response
                connection_class.return_value = connection

                result = check_url("http://example.test/")

                self.assertEqual(set(result), expected_fields)
                self.assertEqual(result["url"], "http://example.test/")
                self.assertEqual(result["status_code"], status)
                self.assertEqual(result["headers"], dict(response_headers))
                self.assertIsInstance(result["elapsed_seconds"], (int, float))
                self.assertGreaterEqual(result["elapsed_seconds"], 0)
                self.assertIsNone(result["error"])

                # A redirect is returned to the caller, not followed.
                connection.request.assert_called_once()

    @patch(
        "webcheck.network.resolve_public_host",
        side_effect=socket.gaierror("Simulated DNS failure"),
    )
    def test_dns_failure_follows_stable_result_contract(self, resolver):
        expected_fields = {
            "url",
            "status_code",
            "headers",
            "elapsed_seconds",
            "error",
        }

        result = check_url("http://example.test/")

        self.assertEqual(set(result), expected_fields)
        self.assertEqual(result["url"], "http://example.test/")
        self.assertIsNone(result["status_code"])
        self.assertEqual(result["headers"], {})
        self.assertIsInstance(result["elapsed_seconds"], (int, float))
        self.assertGreaterEqual(result["elapsed_seconds"], 0)
        self.assertEqual(
            result["error"],
            "DNS resolution failed: Simulated DNS failure",
        )


def _run_drip_response(parts, interval, timeout, *, with_probe=False):
    """Serve one raw HTTP response with optional pauses between byte chunks."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(2)
    port = listener.getsockname()[1]
    accepted = []
    stop = threading.Event()

    def serve():
        connection = None
        try:
            connection, _ = listener.accept()
            accepted.append(connection)
            connection.settimeout(2)
            request = b""
            while b"\r\n\r\n" not in request:
                chunk = connection.recv(4096)
                if not chunk:
                    return
                request += chunk
            for part in parts:
                if stop.is_set():
                    break
                try:
                    connection.sendall(part)
                except OSError:
                    break
                if interval and stop.wait(interval):
                    break
            try:
                while connection.recv(4096):
                    pass
            except OSError:
                pass
        except OSError:
            pass
        finally:
            if connection is not None:
                connection.close()
            listener.close()

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    probe = Probe(local=True) if with_probe else None
    started = time.monotonic()
    try:
        result = check_url(
            f"http://127.0.0.1:{port}/",
            timeout=timeout,
            probe=probe,
            allow_local=probe is None,
        )
    finally:
        elapsed = time.monotonic() - started
        stop.set()
        listener.close()
        if accepted:
            accepted[0].close()
        worker.join(timeout=1)
    return result, probe, elapsed


class TestAbsoluteHTTPDeadline(unittest.TestCase):
    def test_slow_response_headers_obey_absolute_deadline(self):
        slow_line = b"X-Slow: " + b"x" * 40 + b"\r\n"
        parts = [
            b"HTTP/1.1 200 OK\r\n",
            b"Content-Type: text/plain\r\n",
            *[bytes((value,)) for value in slow_line],
            b"\r\n",
        ]
        result, _, elapsed = _run_drip_response(parts, 0.04, 0.35)
        self.assertIsNone(result["status_code"])
        self.assertIn("deadline exceeded", result["error"].lower())
        self.assertLess(elapsed, 0.9)

    def test_slow_drip_response_body_cannot_reset_deadline_and_closes_socket(self):
        body = b"x" * 20
        parts = [
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 20\r\n\r\n",
            *[bytes((value,)) for value in body],
        ]
        closed_fds = []
        original_close = PinnedHTTPConnection.close

        def track_close(connection):
            sock = connection.sock
            original_close(connection)
            if sock is not None:
                closed_fds.append(sock.fileno())

        with patch.object(PinnedHTTPConnection, "close", track_close):
            result, _, elapsed = _run_drip_response(parts, 0.06, 0.35, with_probe=True)

        self.assertIsNone(result["status_code"])
        self.assertIn("deadline exceeded", result["error"].lower())
        self.assertLess(elapsed, 0.9)
        self.assertEqual(closed_fds, [-1])

    def test_response_finishing_within_deadline_succeeds(self):
        parts = [
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html\r\n"
            b"Content-Length: 5\r\n\r\nhello"
        ]
        result, probe, elapsed = _run_drip_response(parts, 0, 1.0, with_probe=True)
        self.assertEqual(result["status_code"], 200)
        self.assertIsNone(result["error"])
        self.assertEqual(probe.html, "hello")
        self.assertLess(elapsed, 0.75)

    def test_redirect_hops_share_assessments_original_deadline(self):
        class RedirectThenDripHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", "/slow")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return

                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n")
                for value in b"X-Slow: " + b"x" * 40 + b"\r\n\r\n":
                    try:
                        self.request.sendall(bytes((value,)))
                    except OSError:
                        return
                    time.sleep(0.04)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), RedirectThenDripHandler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        started = time.monotonic()
        try:
            report = assess(
                f"http://127.0.0.1:{server.server_address[1]}/start",
                allow_local=True,
                timeout=1.0,
            )
            elapsed = time.monotonic() - started
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)

        self.assertEqual(len(report["chain"]), 2)
        self.assertIsNone(report["chain"][-1]["status"])
        self.assertLess(elapsed, 1.4)


if __name__ == "__main__":
    unittest.main()

# --- migrated from test_https_integration.py ---


FIXTURES = Path(__file__).parent / "fixtures"
CA_CERT = FIXTURES / "ca.crt"
SERVER_CERT = FIXTURES / "server.crt"
SERVER_KEY = FIXTURES / "server.key"
LOCAL_CERT = FIXTURES / "local.crt"
LOCAL_KEY = FIXTURES / "local.key"
EXPIRED_CERT = FIXTURES / "expired.crt"
EXPIRED_KEY = FIXTURES / "expired.key"


class QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"local TLS test passed")

    def log_message(self, format, *args):
        pass


class LocalHTTPSTestServer:
    """Run a real HTTPS server on loopback."""

    def __init__(self, certfile, keyfile):
        # Load the certificate before binding so a missing fixture fails
        # without leaking a listening socket.
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(
            certfile=certfile,
            keyfile=keyfile,
        )

        self.server = http.server.HTTPServer(
            ("127.0.0.1", 0),
            QuietHandler,
        )

        self.server.socket = server_context.wrap_socket(
            self.server.socket,
            server_side=True,
        )

        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            daemon=True,
        )

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class TestHTTPSIntegration(unittest.TestCase):
    def run_local_check(self, client_context, certfile=SERVER_CERT, keyfile=SERVER_KEY):
        with LocalHTTPSTestServer(certfile, keyfile) as server:
            # Only this test resolves example.test to loopback.
            # Production DNS filtering remains unchanged.
            address_info = (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", server.port),
            )

            with (
                patch(
                    "webcheck.network.resolve_public_host",
                    return_value=[address_info],
                ),
                patch(
                    "webcheck.network.ssl.create_default_context",
                    return_value=client_context,
                ),
            ):
                return check_url(
                    f"https://example.test:{server.port}/",
                    timeout=3,
                )

    def test_trusted_certificate_and_matching_san_succeed(self):
        context = ssl.create_default_context(cafile=CA_CERT)

        result = self.run_local_check(context)

        self.assertEqual(
            result["status_code"],
            200,
            msg=f"Unexpected check result: {result!r}",
        )
        self.assertIsNone(
            result["error"],
            msg=f"Unexpected check error: {result['error']!r}",
        )

    def test_untrusted_certificate_is_rejected(self):
        # System trust store does not include our private test CA.
        context = ssl.create_default_context()

        result = self.run_local_check(context)

        self.assertIsNone(result["status_code"])
        self.assertIsNotNone(result["error"])
        self.assertIn(
            "CERTIFICATE_VERIFY_FAILED",
            result["error"],
        )

    def test_trusted_certificate_with_wrong_san_is_rejected(self):
        context = ssl.create_default_context(cafile=CA_CERT)

        result = self.run_local_check(
            context,
            certfile=FIXTURES / "wrong-server.crt",
            keyfile=FIXTURES / "wrong-server.key",
        )

        self.assertIsNone(result["status_code"])
        self.assertIsNotNone(result["error"])
        self.assertIn(
            "CERTIFICATE_VERIFY_FAILED",
            result["error"],
        )


# --- added during final release audit: security edge cases ---


class TestSecurityEdgeCases(unittest.TestCase):
    """Oversized bodies, malformed HTTP responses, expired certificates."""

    def test_oversized_html_body_is_truncated_not_fully_buffered(self):
        payload = (
            b"<html><head><title>big</title></head><body>"
            + b"x" * (LIMIT + 5000)
            + b"</body></html>"
        )

        class BigHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), BigHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            probe = Probe(local=True)
            result = check_url(
                f"http://127.0.0.1:{server.server_address[1]}/",
                timeout=5,
                probe=probe,
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        self.assertIsNone(result["error"], result["error"])
        self.assertEqual(result["status_code"], 200)
        self.assertTrue(probe.data.get("truncated"), probe.data)
        self.assertIsNotNone(probe.html)
        self.assertLessEqual(len(probe.html), LIMIT)

    def test_garbage_status_line_fails_without_raising(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def serve_once():
            conn, _ = listener.accept()
            try:
                conn.recv(1024)
                conn.sendall(b"NOT-HTTP-AT-ALL\r\n\r\n")
            finally:
                conn.close()
                listener.close()

        thread = threading.Thread(target=serve_once, daemon=True)
        thread.start()

        try:
            result = check_url(f"http://127.0.0.1:{port}/", timeout=3, allow_local=True)
            thread.join(timeout=3)
        finally:
            listener.close()

        self.assertIsNone(result["status_code"])
        self.assertTrue(result["error"], "expected an error for garbage HTTP")

    def test_invalid_content_length_fails_with_probe(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def serve_once():
            conn, _ = listener.accept()
            try:
                conn.recv(1024)
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/html\r\n"
                    b"Content-Length: not-a-number\r\n"
                    b"\r\n"
                    b"<html></html>"
                )
            finally:
                conn.close()
                listener.close()

        thread = threading.Thread(target=serve_once, daemon=True)
        thread.start()

        try:
            probe = Probe(local=True)
            result = check_url(f"http://127.0.0.1:{port}/", timeout=3, probe=probe)
            thread.join(timeout=3)
        finally:
            listener.close()

        self.assertIsNone(result["status_code"])
        self.assertTrue(result["error"], "expected an error for invalid length")

    def test_expired_certificate_is_rejected(self):
        context = ssl.create_default_context(cafile=EXPIRED_CERT)
        with LocalHTTPSTestServer(EXPIRED_CERT, EXPIRED_KEY) as server:
            address_info = (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", server.port),
            )
            with (
                patch(
                    "webcheck.network.resolve_public_host",
                    return_value=[address_info],
                ),
                patch(
                    "webcheck.network.ssl.create_default_context",
                    return_value=context,
                ),
            ):
                result = check_url(
                    f"https://example.test:{server.port}/",
                    timeout=5,
                )

        self.assertIsNone(result["status_code"])
        self.assertTrue(result["error"], "expired certificate must fail")
        self.assertIn("expired", result["error"].lower())

    def test_trusted_loopback_certificate_succeeds(self):
        """Control case for the local-HTTPS fixture (verification stays on)."""
        context = ssl.create_default_context(cafile=LOCAL_CERT)
        with LocalHTTPSTestServer(LOCAL_CERT, LOCAL_KEY) as server:
            address_info = (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("127.0.0.1", server.port),
            )
            with (
                patch(
                    "webcheck.network.resolve_public_host",
                    return_value=[address_info],
                ),
                patch(
                    "webcheck.network.ssl.create_default_context",
                    return_value=context,
                ),
            ):
                result = check_url(
                    f"https://example.test:{server.port}/",
                    timeout=5,
                )

        self.assertIsNone(result["error"], result["error"])
        self.assertEqual(result["status_code"], 200)


if __name__ == "__main__":
    unittest.main()
