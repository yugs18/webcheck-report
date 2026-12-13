import socketserver
import subprocess
import tempfile
import unittest
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from webcheck.evidence import compare
from webcheck.local import analyze
from webcheck.probe import target
from webcheck.relay import Handler, dispatch


class Capture(unittest.TestCase):
    def test_offline(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch("socket.socket", side_effect=AssertionError),
        ):
            p = Path(d) / "index.html"
            p.write_text(
                '<meta property="og:type"><meta name="twitter:card"><link rel="icon"><script src="http://localhost/"></script><main><h1>Hi</h1><img width="3" height="4" loading="lazy">'
            )
            out = analyze(p)["indicators"]
            self.assertEqual(out["missing_alt"], 1)
            self.assertEqual(out["http_sources"], 1)
            self.assertEqual(out["lazy"], 1)
            with self.assertRaises(ValueError):
                target("http://localhost:3000/")
            with self.assertRaises(ValueError):
                analyze(Path(d))

    def test_changes(self):
        def report(state):
            return {
                "url": "unit",
                "score": 1,
                "checks": [{"name": "one", "state": state}],
            }

        for a, b, expected in [
            ("warning", "warning", "Persistent"),
            ("warning", "info", "No longer assessable"),
            ("pass", "fail", "Newly observed"),
            ("info", "fail", "Inconclusive"),
        ]:
            self.assertEqual(
                compare(report(a), report(b))["changes"][0]["state"], expected
            )
        with self.assertRaises(ValueError):
            compare(report("fail"), {"url": "other"})

    def test_unix_channel(self):
        url = "https://example.test/"
        value = {"url": url, "checks": [], "score": None}
        with (
            tempfile.TemporaryDirectory() as d,
            socketserver.UnixStreamServer(d + "/ipc", Handler) as server,
            patch(
                "webcheck.relay.run",
                side_effect=[
                    value,
                    subprocess.TimeoutExpired("job", 22),
                    {"url": "other"},
                    ValueError("bad"),
                ],
            ),
        ):
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                self.assertEqual(dispatch(d + "/ipc", url), value)
                for exc in [subprocess.TimeoutExpired, ValueError, ValueError]:
                    with self.assertRaises(exc):
                        dispatch(d + "/ipc", url)
            finally:
                server.shutdown()
                thread.join()
