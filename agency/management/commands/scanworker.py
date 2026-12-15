"""Run due schedules and dispatch at most one assessment at a time."""

import logging
import subprocess
import time

from django.conf import settings
from django.core.mail import send_mail
from django.core.management.base import BaseCommand
from django.db import close_old_connections, connection
from django.utils import timezone

from agency.jobs import active, approved, claim, schedule
from agency.models import Job, Site
from webcheck.relay import dispatch
from webcheck.supervisor import run


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")

    def handle(self, *args, **options):
        while True:
            if not connection.in_atomic_block:
                close_old_connections()
            for pk, aid in (
                Site.objects.filter(archived=False, due__lte=timezone.now())
                .order_by("due")
                .values_list("pk", "agency_id")[:5]
            ):
                schedule(pk, aid)
            job = claim()
            if job:
                self.process(job)
            if options["once"]:
                return
            time.sleep(2)

    def process(self, job):
        site = job.site
        a = site.agency
        report = None
        try:
            if site.archived or not active(a) or not approved(site):
                raise ValueError("Scope withdrawn")
            if settings.RUNNER_SOCKET:
                report = dispatch(
                    settings.RUNNER_SOCKET, site.url, allow_local=settings.LOCAL
                )
            elif settings.LOCAL:
                report = run(site.url, allow_local=True)
            else:
                raise ValueError("Runner required")
            state = "complete" if report["score"] is not None else "unrated"
        except subprocess.TimeoutExpired:
            state = "timeout"
        except (OSError, ValueError, subprocess.SubprocessError):
            state = "failed"
        saved = Job.objects.filter(pk=job.pk, state="running", lease=job.lease).update(
            report=report, state=state, finished=timezone.now()
        )
        logging.warning("scan %s %s", job.pk, state)
        if saved and a.notify and a.owner.email and active(a):
            text = (
                f"Assessment {job.pk}: {state}. Sign in to your workspace for details."
            )
            try:
                send_mail(
                    "WebCheck assessment update",
                    text,
                    None,
                    [a.owner.email],
                    html_message=f"<p>{text}</p>",
                )
            except OSError:
                logging.warning("notification failed job=%s", job.pk)
