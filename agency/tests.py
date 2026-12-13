import subprocess
import tempfile
from io import BytesIO
from secrets import token_urlsafe
from unittest.mock import patch

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import Client, TestCase
from PIL import Image
from pypdf import PdfReader

from webcheck.assessment import assess

from .models import Agency, Cooldown, Job


class DashboardTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.key = token_urlsafe(32)
        cls.owner = User.objects.create_user("first", password=cls.key)
        cls.a = Agency.objects.create(owner=cls.owner)
        cls.a.approval_set.create(host="example.test")
        cls.a.approval_set.create(host="new.test")
        cls.site = cls.a.site_set.create(url="https://example.test/")
        cls.other = User.objects.create_user("second")
        cls.b = Agency.objects.create(owner=cls.other, name="Hidden tenant")
        cls.hidden = cls.b.site_set.create(url="https://hidden.test/")

    def setUp(self):
        self.client.force_login(self.owner)

    def post(self, action, **fields):
        return self.client.post("/change/", {"action": action, **fields})

    def test_auth(self):
        c = Client()
        self.assertEqual(c.get("/").status_code, 302)
        self.assertEqual(
            c.post("/login/", {"username": "first", "password": self.key}).status_code,
            302,
        )
        self.assertContains(c.get("/"), "Portfolio")
        c.post("/logout/", {"confirm": "1"})
        self.assertEqual(c.get("/").status_code, 302)
        self.assertNotEqual(self.owner.password, self.key)

    def test_login_throttled(self):
        c = Client()
        for _ in range(7):
            r = c.post("/login/", {"username": "first", "password": ""})
        self.assertEqual(r.status_code, 429)

    def test_csrf_and_methods(self):
        c = Client(enforce_csrf_checks=True)
        c.force_login(self.owner)
        self.assertEqual(c.post("/change/", {"action": "remove"}).status_code, 403)
        self.assertEqual(c.get("/change/").status_code, 405)

    def test_cross_tenant(self):
        job = Job.objects.create(
            site=self.hidden, state="complete", report={"score": 50}
        )
        r = self.client.get("/")
        self.assertNotContains(r, "hidden.test")
        self.assertNotContains(r, "Hidden tenant")
        for op in ("remove", "scan"):
            self.assertEqual(self.post(op, site=self.hidden.pk).status_code, 404)
        for kind in ("pdf", "json"):
            url = f"/report/{job.pk}.{kind}"
            self.assertEqual(self.client.get(url).status_code, 404)
            self.assertEqual(Client().get(url).status_code, 302)
        self.assertTrue(Job.objects.filter(pk=job.pk).exists())
        self.a.refresh_from_db()
        self.assertEqual(self.a.used, 0)

    def test_website_limits(self):
        self.a.sites = 2
        self.a.save()
        for url in (
            "http://localhost",
            "https://127.0.0.1",
            "https://example.test",
            "https://another.test",
            "https://limit.test",
        ):
            self.post("add", url=url)
        self.assertEqual(self.a.site_set.count(), 2)
        self.assertTrue(self.a.site_set.filter(url="https://another.test/").exists())

    def test_cooldown_and_quota(self):
        self.a.quota = 2
        self.a.save()
        self.post("scan", site=self.site.pk)
        self.post("scan", site=self.site.pk)
        Job.objects.update(state="failed")
        self.post("scan", site=self.site.pk)
        self.assertEqual(Job.objects.count(), 1)
        Cooldown.objects.all().delete()
        self.post("scan", site=self.site.pk)
        self.post("remove", site=self.site.pk)
        self.assertEqual(Job.objects.count(), 0)
        self.post("add", url="https://new.test")
        self.post("scan", site=self.a.site_set.get().pk)
        self.assertEqual(Job.objects.count(), 0)
        self.a.refresh_from_db()
        self.assertEqual(self.a.used, 2)

    def test_bad_branding(self):
        for data in (b"<svg/>", b"x" * 131073, b"x" * 190000):
            self.post(
                "brand",
                name="bad",
                color="#112233",
                image=SimpleUploadedFile("bad.png", data),
            )
        self.post("brand", name="bad", color="invalid")
        self.a.refresh_from_db()
        self.assertNotEqual(self.a.name, "bad")
        self.assertFalse(self.a.logo)

    def test_export_and_brand(self):
        img = BytesIO()
        Image.new("RGB", (16, 16)).save(img, "PNG")
        self.post(
            "brand",
            name="Example Studio",
            footer="Review",
            contact="Office",
            color="#0000FF",
            image=SimpleUploadedFile("a.png", img.getvalue()),
            quota=999,
            owner=self.other.pk,
        )
        self.a.refresh_from_db()
        self.assertTrue(self.a.logo)
        self.assertEqual(self.a.quota, 25)
        self.assertEqual(self.a.owner_id, self.owner.pk)
        with patch(
            "webcheck.assessment.check_url",
            return_value={"status_code": 200, "error": None, "elapsed_seconds": 0.2},
        ):
            report = assess(self.site.url)
        report["checks"][0]["evidence"] = "<script>alert(0)</script>"
        job = Job.objects.create(site=self.site, report=report, state="complete")
        self.assertNotContains(self.client.get("/"), "<script>")
        r = self.client.get(f"/report/{job.pk}.pdf")
        self.assertIn(
            "Example Studio", PdfReader(BytesIO(r.content)).pages[0].extract_text()
        )
        self.assertIn("no-store", r["Cache-Control"])
        self.assertEqual(
            self.client.get(f"/report/{job.pk}.json").json()["agency"]["footer"],
            "Review",
        )

    def test_worker(self):
        with (
            patch(
                "agency.management.commands.scanworker.run",
                side_effect=[{"score": 86}, subprocess.TimeoutExpired("worker", 22)],
            ),
            patch(
                "agency.management.commands.scanworker.open",
                side_effect=lambda *args: tempfile.TemporaryFile(),
                create=True,
            ),
        ):
            for state in ("complete", "timeout"):
                job = Job.objects.create(site=self.site)
                call_command("scanworker", once=True)
                job.refresh_from_db()
                self.assertEqual(job.state, state)

    def test_running_delete(self):
        job = Job.objects.create(site=self.site, state="running")
        self.post("remove", site=self.site.pk)
        self.assertTrue(Job.objects.filter(pk=job.pk).exists())

    def test_approval_and_revocation(self):
        call_command("permit", "first", self.site.url, revoke=True)
        call_command("permit", "second", self.site.url)
        self.post("scan", site=self.site.pk)
        self.assertFalse(Job.objects.exists())
        call_command("permit", "first", self.site.url)
        self.post("scan", site=self.site.pk)
        self.assertTrue(Job.objects.exists())
        call_command("permit", "first", self.site.url, revoke=True)
        with (
            patch("agency.management.commands.scanworker.run") as scan,
            patch(
                "agency.management.commands.scanworker.open",
                side_effect=lambda *args: tempfile.TemporaryFile(),
                create=True,
            ),
        ):
            call_command("scanworker", once=True)
            scan.assert_not_called()
            self.assertEqual(Job.objects.get().state, "failed")

    def test_provision(self):
        with patch(
            "agency.management.commands.createagency.getpass",
            return_value=token_urlsafe(32),
        ):
            call_command("createagency", "third")
        owner = Agency.objects.get(owner__username="third").owner
        self.assertFalse(owner.is_staff)
        self.assertFalse(owner.is_superuser)

    def test_month_rollover(self):
        self.a.used = self.a.quota
        self.a.month = "2000-01"
        self.a.save()
        self.post("scan", site=self.site.pk)
        self.a.refresh_from_db()
        self.assertEqual(self.a.used, 1)
