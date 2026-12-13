import uuid

from django.contrib.auth.models import User
from django.core.validators import RegexValidator
from django.db import models


class Agency(models.Model):
    owner = models.OneToOneField(User, on_delete=models.CASCADE)
    name = models.CharField(max_length=60, default="My agency")
    footer = models.CharField(max_length=90, blank=True)
    contact = models.CharField(max_length=80, blank=True)
    color = models.CharField(
        max_length=7,
        default="#006957",
        validators=[RegexValidator(r"^#[0-9a-fA-F]{6}\Z")],
    )
    logo = models.BinaryField(blank=True, default=bytes)
    plan = models.CharField(max_length=32, default="Demo")
    sites = models.PositiveIntegerField(default=5)
    quota = models.PositiveIntegerField(default=25)
    month = models.CharField(max_length=7, blank=True)
    used = models.PositiveIntegerField(default=0)


class Site(models.Model):
    agency = models.ForeignKey(Agency, on_delete=models.CASCADE)
    url = models.CharField(max_length=2048)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["agency", "url"], name="unique_site")
        ]


class Job(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    site = models.ForeignKey(Site, on_delete=models.CASCADE)
    created = models.DateTimeField(auto_now_add=True)
    state = models.CharField(max_length=16, default="queued")
    report = models.JSONField(null=True)

    class Meta:
        ordering = ["-created"]


class Cooldown(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    until = models.DateTimeField()
    hits = models.PositiveIntegerField(default=0)


class Approval(models.Model):
    """Exact hosts manually confirmed by the operator, never by a dashboard form."""

    agency = models.ForeignKey(Agency, on_delete=models.CASCADE)
    host = models.CharField(max_length=253)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["agency", "host"], name="authorized_host")
        ]
