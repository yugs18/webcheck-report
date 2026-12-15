"""Local (loopback) targets through the dashboard, gated by WEBCHECK_LOCAL."""

from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase, override_settings

from webcheck.local_target import is_loopback_host

from .jobs import approved, enqueue
from .models import Agency, Job, Site


class LocalTargetWebTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.owner = User.objects.create_user("localdev")
        cls.agency = Agency.objects.create(owner=cls.owner)

    def setUp(self):
        self.client.force_login(self.owner)

    def post(self, action, **fields):
        return self.client.post("/change/", {"action": action, **fields})

    def test_add_loopback_site_with_checkbox(self):
        response = self.post("add", url="http://127.0.0.1:8000/", local="1")
        self.assertEqual(response.status_code, 302)
        site = Site.objects.get()
        self.assertEqual(site.url, "http://127.0.0.1:8000/")

    def test_add_localhost_ipv6_and_custom_port(self):
        for url in ("http://localhost:3000/", "http://[::1]:5173/"):
            with self.subTest(url=url):
                self.post("add", url=url, local="1")
        self.assertEqual(
            set(Site.objects.values_list("url", flat=True)),
            {"http://localhost:3000/", "http://[::1]:5173/"},
        )

    def test_add_loopback_without_checkbox_is_rejected(self):
        response = self.post("add", url="http://127.0.0.1:8000/")
        self.assertEqual(response.status_code, 302)
        self.assertFalse(Site.objects.exists())

    def test_add_private_ip_rejected_even_with_checkbox(self):
        for url in ("http://192.168.1.1/", "http://169.254.169.254/", "http://10.0.0.1:8000/"):
            with self.subTest(url=url):
                response = self.post("add", url=url, local="1")
                self.assertEqual(response.status_code, 302)
        self.assertFalse(Site.objects.exists())

    @override_settings(LOCAL=False)
    def test_hosted_mode_ignores_forged_local_checkbox(self):
        response = self.post("add", url="http://127.0.0.1:8000/", local="1")
        self.assertEqual(response.status_code, 404)
        self.assertFalse(Site.objects.exists())

    @override_settings(LOCAL=False)
    def test_hosted_mode_rejects_loopback_without_checkbox(self):
        response = self.post("add", url="http://127.0.0.1:8000/")
        self.assertEqual(response.status_code, 302)
        self.assertFalse(Site.objects.exists())

    def test_loopback_site_is_preapproved_in_local_mode(self):
        site = self.agency.site_set.create(url="http://127.0.0.1:8000/")
        self.assertTrue(is_loopback_host("127.0.0.1"))
        self.assertTrue(approved(site))
        self.assertEqual(enqueue(site), "")
        self.assertEqual(Job.objects.count(), 1)

    @override_settings(LOCAL=False)
    def test_loopback_never_autoapproved_in_hosted_mode(self):
        site = self.agency.site_set.create(url="http://127.0.0.1:8000/")
        self.assertFalse(approved(site))
        self.assertTrue(enqueue(site))  # rejection reason, no job created
        self.assertFalse(Job.objects.exists())

    def test_dashboard_offers_loopback_option_in_local_mode(self):
        response = self.client.get("/")
        self.assertContains(response, 'name="local"')
        self.assertContains(response, "Loopback dev server")

    @override_settings(LOCAL=False)
    def test_dashboard_hides_loopback_option_in_hosted_mode(self):
        response = self.client.get("/")
        self.assertNotContains(response, 'name="local"')

    def test_loopback_site_shows_verified_without_txt_challenge(self):
        self.post("add", url="http://127.0.0.1:8000/", local="1")
        site = Site.objects.get()
        response = self.client.get(f"/?view=Websites&site={site.pk}")
        self.assertContains(response, "Verified")

    def test_worker_dispatch_receives_allow_local(self):
        from .management.commands.scanworker import Command

        site = self.agency.site_set.create(url="http://127.0.0.1:8000/")
        self.assertEqual(enqueue(site), "")
        fake_report = {"score": 60, "checks": [], "url": site.url}
        with patch(
            "agency.management.commands.scanworker.run", return_value=fake_report
        ) as run_mock:
            Command().handle(once=True)
        run_mock.assert_called_once_with(site.url, allow_local=True)
        job = Job.objects.get()
        self.assertEqual(job.state, "complete")
        self.assertEqual(job.report, fake_report)

    @override_settings(LOCAL=False, RUNNER_SOCKET="/ipc/review.sock")
    def test_hosted_dispatch_never_passes_allow_local(self):
        from .management.commands.scanworker import Command

        site = self.agency.site_set.create(url="https://approved.test/")
        self.agency.approval_set.create(host="approved.test")
        self.assertEqual(enqueue(site), "")
        fake_report = {"score": 70, "checks": [], "url": site.url}
        with patch(
            "agency.management.commands.scanworker.dispatch", return_value=fake_report
        ) as dispatch_mock:
            Command().handle(once=True)
        dispatch_mock.assert_called_once_with(
            "/ipc/review.sock", site.url, allow_local=False
        )


if __name__ == "__main__":
    import unittest

    unittest.main()
