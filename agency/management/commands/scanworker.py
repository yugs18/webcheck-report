"""One sequential queue consumer per local database."""

import fcntl
import logging
import subprocess
import time
from urllib.parse import urlsplit

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import transaction

from agency.models import Approval, Job
from webcheck.supervisor import run


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")

    def handle(self, *args, **options):
        with open(str(settings.DATABASES["default"]["NAME"]) + ".lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            Job.objects.filter(state="running").update(state="interrupted")
            while True:
                with transaction.atomic():
                    job = (
                        Job.objects.filter(state="queued")
                        .select_related("site")
                        .order_by("created")
                        .first()
                    )
                    if job:
                        job.state = "running"
                        job.save(update_fields=["state"])
                if job:
                    report = None
                    try:
                        if not Approval.objects.filter(
                            agency_id=job.site.agency_id,
                            host=urlsplit(job.site.url).hostname,
                            agency__owner__is_active=True,
                        ).exists():
                            raise ValueError("Approval withdrawn")
                        report = run(job.site.url)
                        state = "complete" if report["score"] is not None else "unrated"
                    except subprocess.TimeoutExpired:
                        state = "timeout"
                    except (OSError, ValueError, subprocess.SubprocessError):
                        state = "failed"
                    Job.objects.filter(
                        pk=job.pk, site_id=job.site_id, state="running"
                    ).update(state=state, report=report)
                    logging.warning("scan %s %s", job.pk, state)
                if options["once"]:
                    return
                time.sleep(1)
