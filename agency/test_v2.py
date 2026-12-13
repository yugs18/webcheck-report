from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from secrets import token_urlsafe
from unittest.mock import patch

from django.contrib.auth.models import User
from django.core import mail
from django.db import connection, connections
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.utils import timezone

from webcheck.assessment import assess
from webcheck.evidence import compare

from .jobs import claim, enqueue, schedule
from .models import Agency, Job, Membership, Site, Usage


@override_settings(WEBCHECK_LOCAL=True, SHARING=True, SIGNUP=True)
class V2(TestCase):
    def setUp(self):
        self.owner = User.objects.create_user("owner")
        self.client.force_login(self.owner)
        self.a = Agency.objects.create(owner=self.owner)
        self.site = self.a.site_set.create(url="https://unit.test/")
        self.url = f"/site/{self.site.pk}/"

    def test_txt(self):
        self.client.post(self.url, {"action": "challenge"})
        self.site.refresh_from_db()
        value = self.site.challenge
        with patch("agency.portal.dns.resolver.resolve") as resolver:
            resolver.return_value = [type("TXT", (), {"strings": [value.encode()]})]
            self.client.post(self.url, {"action": "verify"})
            self.assertEqual(resolver.call_args.args[0], "_webcheck.unit.test.")
            self.assertEqual(self.a.approval_set.count(), 1)
            self.client.post(self.url, {"action": "revoke"})
            self.client.post(self.url, {"action": "verify"})
            self.assertFalse(self.a.approval_set.exists())

    def test_expired(self):
        self.a.approval_set.create(
            host="unit.test", valid_until=timezone.now() - timedelta(minutes=1)
        )
        self.assertTrue(enqueue(self.site))
        self.assertFalse(Job.objects.exists())

    def test_register(self):
        c = Client()
        pw = token_urlsafe()
        r = c.post(
            "/register/",
            {
                "username": "fresh",
                "password1": pw,
                "password2": pw,
                "email": "fresh@example.test",
            },
        )
        self.assertEqual(r.status_code, 302)
        code = mail.outbox[0].body.splitlines()[-1]
        self.assertEqual(Client().post("/confirm/", {"code": code}).status_code, 404)
        self.assertEqual(c.post("/confirm/", {"code": code}).status_code, 302)
        self.assertTrue(Agency.objects.filter(owner__username="fresh").exists())
        self.assertEqual(c.post("/confirm/", {"code": code}).status_code, 404)

    def test_invite(self):
        email = "reader@example.test"
        self.client.post(
            "/team/", {"email": email, "action": "invite", "role": "viewer"}
        )
        code = mail.outbox[0].body.splitlines()[-1]
        pw = token_urlsafe()
        c = Client()
        c.post(
            "/register/",
            {
                "username": "reader",
                "email": email,
                "password1": pw,
                "password2": pw,
                "invitation": code,
            },
        )
        m = Membership.objects.get()
        c.force_login(m.user)
        self.assertContains(c.get("/"), "unit.test")
        self.assertEqual(
            c.post("/change/", {"action": "remove", "site": self.site.pk}).status_code,
            404,
        )
        self.client.post("/team/", {"id": m.pk, "action": "remove"})
        self.assertEqual(c.get("/").status_code, 404)

    def test_schedule(self):
        self.a.approval_set.create(host="unit.test")
        self.site.frequency = "weekly"
        self.site.due = timezone.now()
        self.site.save()
        schedule(self.site.pk, self.a.pk)
        schedule(self.site.pk, self.a.pk)
        self.assertEqual(Job.objects.count(), 1)
        self.client.post(self.url, {"action": "cancel"})
        self.assertIsNone(claim())
        self.assertEqual(Usage.objects.count(), 1)

    def test_snapshot(self):
        self.a.approval_set.create(host="unit.test")
        enqueue(self.site)
        job = Job.objects.get()
        self.a.name = "another"
        self.a.save()
        job.report = {"score": None}
        job.save()
        self.assertEqual(
            self.client.get(f"/report/{job.pk}.json").json()["agency"]["name"],
            "My agency",
        )

    def test_sharing(self):
        with patch(
            "webcheck.assessment.check_url",
            return_value={"status_code": 200, "elapsed_seconds": 1, "error": None},
        ):
            r = assess(self.site.url)
        job = self.site.job_set.create(state="complete", report=r)
        path = f"/share/{job.pk}/"
        token = self.client.post(path, {"go": 1}).context["link"].split("#")[1]
        guest = Client()
        self.assertContains(guest.post("/access/", {"code": token}), "Health score")
        self.assertEqual(
            guest.post("/access/", {"code": token, "pdf": "1"}).status_code, 404
        )
        self.client.post(path, {"revoke": 1})
        self.assertEqual(guest.post("/access/", {"code": token}).status_code, 404)
        for ext in ("html", "summary", "csv"):
            self.assertEqual(
                self.client.get(f"/report/{job.pk}.{ext}").status_code, 200
            )

    def test_lease(self):
        j = self.site.job_set.create(
            state="running", lease=timezone.now() - timedelta(seconds=1)
        )
        self.assertIsNone(claim())
        j.refresh_from_db()
        self.assertEqual(j.state, "interrupted")
        self.assertEqual(self.client.get("/ready/").status_code, 200)

    def test_compare(self):
        old = {
            "url": "a",
            "score": 12,
            "checks": [{"name": "title", "state": "warning"}],
        }
        new = {**old, "score": 14, "checks": [{"name": "title", "state": "pass"}]}
        self.assertEqual(compare(old, new)["changes"][0]["state"], "Resolved")
        new["version"] = "3"
        self.assertIsNone(compare(old, new)["delta"])

    def test_menus(self):
        for name in (
            "Websites",
            "Reports",
            "Monitoring",
            "Branding",
            "Settings",
            "Team",
            "Assessments",
        ):
            self.assertEqual(self.client.get("/?view=" + name).status_code, 200)

    def test_other_owner(self):
        self.client.force_login(User.objects.create_user("other"))
        self.assertEqual(
            self.client.post(self.url, {"action": "challenge"}).status_code, 404
        )


class Concurrent(TransactionTestCase):
    def test_quota_and_claim(self):
        if connection.vendor != "postgresql":
            self.assertEqual(
                connection.settings_dict["OPTIONS"]["transaction_mode"], "IMMEDIATE"
            )
            return
        a = Agency.objects.create(owner=User.objects.create_user("o"), quota=1)
        for host in ("one.test", "two.test"):
            a.site_set.create(url="https://" + host + "/")
            a.approval_set.create(host=host)

        def call(site):
            try:
                return enqueue(site) if site else claim()
            finally:
                connections.close_all()

        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(list(pool.map(call, Site.objects.all())).count(""), 1)
            self.assertEqual(list(pool.map(call, [None, None])).count(None), 1)
        self.assertEqual(Usage.objects.count(), 1)


class Operations(TestCase):
    def setUp(self):
        self.u = User.objects.create_user("operator", email="operator@example.test")
        self.a = Agency.objects.create(owner=self.u, notify=True)
        self.client.force_login(self.u)
        self.site = self.a.site_set.create(url="https://site.test/")
        self.a.approval_set.create(host="site.test")
        self.url = f"/site/{self.site.pk}/"

    def test_monthly_and_archive(self):
        for freq in ("daily", "manual", "monthly"):
            self.client.post(
                self.url, {"action": "update", "label": "Docs", "frequency": freq}
            )
            self.site.refresh_from_db()
            self.assertEqual(self.site.frequency, freq)
        self.client.post(self.url, {"action": "archive"})
        self.site.refresh_from_db()
        self.assertTrue(self.site.archived)
        self.assertTrue(enqueue(self.site))
        self.assertIsNone(self.site.due)
        self.client.post(self.url, {"action": "update", "frequency": "weekly"})
        self.site.refresh_from_db()
        self.assertEqual(self.site.frequency, "manual")

    def test_staff_actions(self):
        self.client.post("/change/", {"action": "notify"})
        self.a.refresh_from_db()
        self.assertFalse(self.a.notify)
        member = Membership.objects.create(
            agency=self.a, user=User.objects.create_user("team"), role="member"
        )
        self.client.post(
            "/team/", {"action": "role", "role": "viewer", "id": member.pk}
        )
        member.refresh_from_db()
        self.assertEqual(member.role, "viewer")
        self.client.post(
            "/team/",
            {"action": "invite", "email": "test@example.test", "role": "admin"},
        )
        self.client.post(
            "/team/", {"action": "revoke", "id": self.a.invite_set.get().pk}
        )
        self.assertFalse(self.a.invite_set.exists())

    def test_reset(self):
        self.u.set_password(token_urlsafe())
        self.u.save()
        self.client.post("/reset/", {"email": self.u.email})
        self.assertIn("/reset/", mail.outbox[0].body)

    def test_queue_guard(self):
        import uuid

        from .models import Cooldown

        key = str(uuid.uuid4())
        self.assertTrue(enqueue(self.site, "abc"))
        self.assertFalse(enqueue(self.site, key))
        Job.objects.update(state="failed")
        self.assertTrue(enqueue(self.site, key))
        Cooldown.objects.update(until=timezone.now())
        self.assertFalse(enqueue(self.site))
        self.assertEqual(Usage.objects.count(), 2)

    def test_notify(self):
        from django.core.management import call_command

        enqueue(self.site)
        with (
            override_settings(RUNNER_SOCKET="/fixture"),
            patch(
                "agency.management.commands.scanworker.dispatch",
                return_value={"score": 1},
            ),
        ):
            call_command("scanworker", once=True)
        self.assertEqual(len(mail.outbox), 1)
        self.assertNotIn(self.site.url, mail.outbox[0].body)

    def test_bad_forms(self):
        self.assertEqual(self.client.get("/live/").status_code, 200)
        self.assertEqual(
            self.client.post(
                "/team/", {"action": "invite", "role": "owner"}
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.post(
                self.url, {"action": "update", "frequency": "never"}
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.post("/confirm/", {"code": "bad"}).status_code, 404
        )

    def test_comparisons(self):
        j = self.site.job_set.create(
            report={"checks": [], "score": None, "url": self.site.url}
        )
        other = self.site.job_set.create(report=j.report)
        path = f"/report/{other.pk}.html"
        self.assertContains(self.client.get(path, {"previous": j.id}), "Compare")
        self.assertEqual(self.client.get(path, {"previous": "bogus"}).status_code, 404)

    def test_plan_cleanup(self):
        from django.core.management import call_command

        call_command("plan", "operator", "suspended")
        self.assertTrue(enqueue(self.site))
        call_command("plan", "operator", "trial", sites=2, quota=8)
        self.a.refresh_from_db()
        self.assertEqual(self.a.quota, 8)
        self.assertFalse(enqueue(self.site))
        Job.objects.update(created=timezone.now() - timedelta(days=40))
        call_command("cleanup", history_days=30, apply=True)
        self.assertTrue(Job.objects.exists())
        Job.objects.update(state="failed")
        call_command("cleanup", history_days=30, apply=True)
        self.assertFalse(Job.objects.exists())
        self.assertTrue(Usage.objects.exists())

    def test_owner_export_delete(self):
        pw = token_urlsafe()
        self.u.set_password(pw)
        self.u.save()
        self.client.force_login(self.u)
        self.assertEqual(
            self.client.post("/delete/", {"confirmation": "DELETE"}).status_code, 403
        )
        data = b"".join(self.client.post("/export/", {"go": "1"}).streaming_content)
        self.assertIn(b"site.test", data)
        self.assertNotIn(b"password", data)
        self.client.post("/delete/", {"confirmation": "DELETE", "password": pw})
        self.assertFalse(Agency.objects.exists())
        self.assertFalse(User.objects.exists())
