"""No public registration and no password arguments in process listings."""

from getpass import getpass

from django.contrib.auth.forms import UserCreationForm
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from agency.models import Agency


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("username")

    def handle(self, *args, **opts):
        form = UserCreationForm(
            {
                "username": opts["username"],
                "password1": getpass("Password: "),
                "password2": getpass("Confirm: "),
            }
        )
        if not form.is_valid():
            raise CommandError(
                " ".join(
                    str(error) for errors in form.errors.values() for error in errors
                )
            )
        with transaction.atomic():
            Agency.objects.create(owner=form.save())
        self.stdout.write("Agency account created.")
