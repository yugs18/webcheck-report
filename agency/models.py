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
    suspended = models.BooleanField(default=False)
    notify = models.BooleanField(default=False)
    trial_end = models.DateTimeField(null=True)
    plan = models.CharField(max_length=32, default="Demo")
    sites = models.PositiveIntegerField(default=5)
    quota = models.PositiveIntegerField(default=25)
    month = models.CharField(max_length=7, blank=True)
    used = models.PositiveIntegerField(default=0)


class Site(models.Model):
    agency = models.ForeignKey(Agency, on_delete=models.CASCADE)
    label = models.CharField(max_length=64, blank=True)
    notes = models.CharField(max_length=500, blank=True)
    tags = models.CharField(max_length=100, blank=True)
    archived = models.BooleanField(default=False)
    challenge = models.CharField(max_length=64, blank=True)
    expires = models.DateTimeField(null=True)
    frequency = models.CharField(max_length=10, default="manual")
    due = models.DateTimeField(null=True, db_index=True)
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
    started = models.DateTimeField(null=True)
    finished = models.DateTimeField(null=True)
    lease = models.DateTimeField(null=True)
    branding = models.JSONField(null=True)
    report = models.JSONField(null=True)

    class Meta:
        ordering = ["-created"]
        indexes = [
            models.Index(fields=["state", "created"]),
            models.Index(fields=["site", "-created"]),
        ]


class Cooldown(models.Model):
    key = models.CharField(max_length=64, primary_key=True)
    until = models.DateTimeField()
    hits = models.PositiveIntegerField(default=0)


class Approval(models.Model):
    """Exact hosts manually confirmed by the operator, never by a dashboard form."""

    agency = models.ForeignKey(Agency, on_delete=models.CASCADE)
    valid_until = models.DateTimeField(null=True)
    host = models.CharField(max_length=253)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["agency", "host"], name="authorized_host")
        ]


class Usage(models.Model):
    agency = models.ForeignKey(Agency, on_delete=models.CASCADE)
    job_id = models.UUIDField(unique=True)
    request_id = models.UUIDField(unique=True, default=uuid.uuid4)
    created = models.DateTimeField(auto_now_add=True)


class Pulse(models.Model):
    updated = models.DateTimeField(auto_now=True)


class Share(models.Model):
    job = models.ForeignKey(Job, on_delete=models.CASCADE)
    digest = models.CharField(max_length=64, unique=True)
    expires = models.DateTimeField()
    downloads = models.BooleanField(default=False)
    views = models.PositiveIntegerField(default=0)


class Membership(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    agency = models.ForeignKey(Agency, on_delete=models.CASCADE)
    role = models.CharField(
        max_length=12,
        choices=[
            ("admin", "Administrator"),
            ("member", "Member"),
            ("viewer", "Viewer"),
        ],
    )


class Invite(models.Model):
    agency = models.ForeignKey(Agency, on_delete=models.CASCADE)
    email = models.EmailField()
    role = models.CharField(max_length=12)
    expires = models.DateTimeField()
    digest = models.CharField(max_length=64, unique=True)
