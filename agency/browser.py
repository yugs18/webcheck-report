"""Opt-in browser test on disposable fixtures; no production network access."""

import json
import os
import resource
import secrets
import socket
import ssl
import time
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import LiveServerTestCase, override_settings
from playwright.sync_api import expect, sync_playwright

from webcheck.assessment import assess
from webcheck.probe import Probe

from .management.commands.scanworker import Command
from .models import Agency, Cooldown, Job, Site


@override_settings(SHARING=True, SIGNUP=True)
class Browser(LiveServerTestCase):
    def database(self, fn):
        from concurrent.futures import ThreadPoolExecutor

        from django.db import connections

        def execute():
            try:
                return fn()
            finally:
                connections.close_all()

        with ThreadPoolExecutor(1) as pool:
            return pool.submit(execute).result()

    def test_flow(self):
        from tests.test_https_integration import (
            CA_CERT,
            SERVER_CERT,
            SERVER_KEY,
            LocalHTTPSTestServer,
            QuietHandler,
        )

        folder = Path(os.getenv("WC_EVIDENCE", "private/demo"))
        folder.mkdir(exist_ok=True, parents=True)
        pw = secrets.token_urlsafe()
        user = User.objects.create_user("demo", password=pw)
        Agency.objects.create(owner=user, name="Harbor Studio · Test workspace")
        ctx = ssl.create_default_context(cafile=CA_CERT)

        def response(handler):
            html = b'<html lang="en"><head><title>Local fixture</title><meta name="viewport" content="width=device-width"></head><body><main><h1>Studio</h1><img alt=""></main></body></html>'
            handler.send_response(200)
            handler.send_header("Content-Type", "text/html")
            handler.send_header("X-Content-Type-Options", "nosniff")
            handler.end_headers()
            handler.wfile.write(html)

        with (
            sync_playwright() as pwright,
            LocalHTTPSTestServer(SERVER_CERT, SERVER_KEY) as server,
            patch.object(QuietHandler, "do_GET", response),
        ):
            browser = pwright.chromium.launch()
            print("Chromium", browser.version)
            page = browser.new_page(viewport={"width": 1370, "height": 900})
            page.set_default_timeout(6000)

            def go(path):
                page.goto(self.live_server_url + path)

            def click(name):
                page.get_by_role("button", name=name, exact=True).click()

            def snap(name):
                self.assertTrue(
                    page.evaluate("document.body.scrollWidth<=innerWidth"), name
                )
                page.screenshot(path=folder / (name + ".png"), full_page=True)

            go("/register/")
            snap("registration")
            go("/login/")
            snap("login")
            page.fill("[name=username]", "demo")
            page.fill("[name=password]", pw)
            click("Sign in →")
            snap("welcome")
            page.fill("[name=url]", "https://example.test/")
            click("+ Add website")
            page.get_by_text("Verify site", exact=True).click()
            snap("verification")
            click("Generate new code")
            site = self.database(Site.objects.get)
            with patch(
                "agency.portal.dns.resolver.resolve",
                return_value=[type("TXT", (), {"strings": [site.challenge.encode()]})],
            ):
                click("Verify ownership")

            def route(url):
                with (
                    patch.object(
                        Probe,
                        "resolve",
                        return_value=[
                            (socket.AF_INET, 1, 6, "", ("127.0.0.1", server.port))
                        ],
                    ),
                    patch("ssl.create_default_context", return_value=ctx),
                ):
                    result = assess(url)
                    result["limitations"] = (
                        "LOCAL TEST FIXTURE: DNS replaced by loopback and test CA trusted. "
                        + result["limitations"]
                    )
                    return result

            for i in range(2):
                go("/")
                click("Run assessment")
                expect(page.get_by_text("Queued", exact=True).first).to_be_visible()
                snap("queued")
                start = time.perf_counter()
                with patch(
                    "agency.management.commands.scanworker.run", side_effect=route
                ):
                    self.database(lambda: Command().handle(once=True))
                print("Fixture dispatch seconds", round(time.perf_counter() - start, 4))
                self.database(lambda: Cooldown.objects.all().delete())
                expect(page.get_by_text("Complete", exact=True).first).to_be_visible(
                    timeout=10000
                )
                go("/")
                if not i:
                    go("/?view=Branding")
                    snap("branding")
                    page.fill("[name=footer]", "Local integration evidence")
                    click("Save branding")
            self.assertEqual(self.database(Job.objects.count), 2)
            snap("overview")
            for name, width in [("tablet", 820), ("mobile", 390)]:
                page.set_viewport_size({"width": width, "height": 900})
                snap(name)
            page.set_viewport_size({"width": 1370, "height": 900})
            for view in ("Websites", "Monitoring", "Settings", "Team", "Reports"):
                go("/?view=" + view)
                snap(view.lower())
            page.get_by_text("View report →").first.click()
            snap("comparison")
            click("Compare")
            snap("report")
            for label, ext in [
                ("Detailed PDF ↓", "pdf"),
                ("Executive PDF", "summary.pdf"),
                ("JSON", "json"),
                ("CSV", "csv"),
            ]:
                start = time.perf_counter()
                with page.expect_download() as info:
                    page.get_by_text(label, exact=True).click()
                info.value.save_as(folder / ("test-fixture." + ext))
                print(ext, "export seconds", round(time.perf_counter() - start, 4))
            self.assertEqual(
                json.loads((folder / "test-fixture.json").read_text())["chain"][0][
                    "status"
                ],
                200,
            )
            click("Create 48-hour link")
            link = page.locator("section p").first.text_content() or ""
            guest = browser.new_page()
            guest.set_default_timeout(15000)
            # Separate the fragment so navigation errors cannot echo the access code.
            guest.add_init_script("location.hash=" + json.dumps(link.split("#")[1]))
            guest.goto(self.live_server_url + "/access/")
            guest.get_by_role("button").click()
            expect(guest.get_by_text("Findings", exact=True)).to_be_visible()
            page.go_back()
            click("Revoke all")
            guest.goto("about:blank")
            guest.goto(self.live_server_url + "/access/")
            with guest.expect_response(lambda r: r.request.method == "POST") as denied:
                guest.get_by_role("button").click()
            self.assertEqual(denied.value.status, 404)
            expect(guest.get_by_text("Findings", exact=True)).to_have_count(0)
            click("Sign out")
            expect(page.get_by_text("Welcome back")).to_be_visible()
            browser.close()
            print(
                "Test process peak RSS KiB",
                resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            )
