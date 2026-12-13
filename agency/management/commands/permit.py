from urllib.parse import urlsplit

from django.contrib.auth.models import User
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from agency.models import Agency, Approval, Membership
from webcheck.probe import target


class Command(BaseCommand):
    help = "After verifying permission, allow this account to scan one exact host on HTTP or HTTPS."

    def add_arguments(self, parser):
        parser.add_argument("owner")
        parser.add_argument("url")
        parser.add_argument("--revoke", action="store_true")

    @transaction.atomic
    def handle(self, *args, **options):
        try:
            owner = User.objects.get(username=options["owner"], is_active=True)
            host = urlsplit(target(options["url"])).hostname
        except (ValueError, User.DoesNotExist) as exc:
            raise CommandError("Unknown active account or invalid URL") from exc
        if Membership.objects.filter(user=owner).exists():
            raise CommandError("Specify agency owner")
        agency, _ = Agency.objects.select_for_update().get_or_create(owner=owner)
        if options["revoke"]:
            Approval.objects.filter(agency=agency, host=host).delete()
            agency.site_set.update(challenge="", expires=None)
        else:
            Approval.objects.update_or_create(
                agency=agency, host=host, defaults={"valid_until": None}
            )
        self.stdout.write("Host policy updated.")
