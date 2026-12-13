"""Operator-assigned plan limits; no payment assertions."""

from datetime import timedelta

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from agency.models import Agency


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("owner")
        parser.add_argument(
            "tier", choices=["trial", "freelancer", "agency", "pro", "suspended"]
        )
        parser.add_argument("--sites", type=int)
        parser.add_argument("--quota", type=int)

    @transaction.atomic
    def handle(self, *args, **opts):
        try:
            a = Agency.objects.select_for_update().get(owner__username=opts["owner"])
        except Agency.DoesNotExist as e:
            raise CommandError("Unknown agency") from e
        a.suspended = opts["tier"] == "suspended"
        if not a.suspended:
            a.plan = opts["tier"]
            a.sites = opts["sites"]
            a.quota = opts["quota"]
            if (
                not a.sites
                or not 1 <= a.sites <= 250
                or not a.quota
                or not 1 <= a.quota <= 10000
            ):
                raise CommandError("Specify --sites 1..250 and --quota 1..10000")
            a.trial_end = (
                timezone.now() + timedelta(days=14) if a.plan == "trial" else None
            )
        a.save()
