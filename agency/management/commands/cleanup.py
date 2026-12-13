"""Count or delete expired and terminal rows; never touches active jobs or usage."""

from datetime import timedelta

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from agency.models import Cooldown, Invite, Job, Share


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("--apply", action="store_true")
        parser.add_argument("--history-days", type=int)

    def handle(self, *args, **opts):
        now = timezone.now()
        days = opts["history_days"]
        groups = [
            Share.objects.filter(expires__lte=now),
            Invite.objects.filter(expires__lte=now),
            Cooldown.objects.filter(until__lt=now - timedelta(days=1)),
        ]
        if days is not None:
            if not 30 <= days <= 3650:
                raise CommandError("Retention must be 30–3650 days")
            groups.append(
                Job.objects.filter(created__lt=now - timedelta(days=days)).exclude(
                    state__in=["running", "queued"]
                )
            )
        for qs in groups:
            self.stdout.write(f"{qs.model.__name__}: {qs.count()} eligible")
            if opts["apply"]:
                qs.delete()
