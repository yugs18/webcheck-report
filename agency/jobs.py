"""Database-backed queue. A singleton row serializes claims across hosts."""

import base64
import calendar
import uuid
from datetime import timedelta
from urllib.parse import urlsplit

from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from django.utils.crypto import salted_hmac

from webcheck.local_target import is_loopback_host

from .models import Agency, Cooldown, Job, Pulse, Site, Usage


@transaction.atomic
def allowed(key, limit, seconds):
    now = timezone.now()
    row, _ = Cooldown.objects.select_for_update().get_or_create(
        key=salted_hmac("rate", key, algorithm="sha256").hexdigest(),
        defaults={"until": now + timedelta(seconds=seconds)},
    )
    if row.until <= now:
        row.hits = 0
        row.until = now + timedelta(seconds=seconds)
    if row.hits >= limit:
        return False
    row.hits += 1
    row.save()
    return True


def approved(site):
    host = urlsplit(site.url).hostname
    # Local mode (WEBCHECK_LOCAL=1) treats loopback targets as authorized:
    # the operator enabled local scans and confirmed the loopback checkbox
    # when adding the site. Hosted deployments have settings.LOCAL False, so
    # this shortcut never exists there — they keep requiring TXT/operator
    # approval for every host, and loopback sites cannot be added at all.
    if settings.LOCAL and is_loopback_host(host or ""):
        return True
    return (
        site.agency.approval_set.filter(host=host)
        .filter(Q(valid_until=None) | Q(valid_until__gt=timezone.now()))
        .exists()
    )


def active(a):
    return (
        not a.suspended
        and a.owner.is_active
        and (not a.trial_end or a.trial_end > timezone.now())
    )


def snapshot(a):
    return dict(
        name=a.name,
        color=a.color,
        contact=a.contact,
        footer=a.footer,
        logo=base64.b64encode(bytes(a.logo)).decode(),
    )


def month():
    return timezone.now().strftime("%Y-%m")


@transaction.atomic
def enqueue(site, request_id=None):
    a = Agency.objects.select_for_update().get(pk=site.agency_id)
    site = Site.objects.select_for_update().get(pk=site.pk, agency=a)
    if site.archived or not active(a):
        return "Account or website inactive."
    if not approved(site):
        return "Verify this hostname before scanning."
    if a.month != month():
        a.month = month()
        a.used = 0
    if a.used >= a.quota:
        return "Monthly quota reached. Wait for the next UTC month."
    if site.job_set.filter(state__in=["queued", "running"]).exists():
        return "Scan pending."
    try:
        identifier = uuid.UUID(request_id) if request_id else uuid.uuid4()
    except ValueError:
        return "Invalid submission."
    identifier = uuid.uuid5(identifier, str(a.pk))
    if Usage.objects.filter(agency=a, request_id=identifier).exists():
        return "Already submitted."
    if a.site_set.filter(job__state="queued").count() >= 10:
        return "Agency queue full. Try later."
    if not allowed("host:" + str(urlsplit(site.url).hostname), 1, 60):
        return "Target cooldown: retry in a minute."
    job = site.job_set.create(branding=snapshot(a))
    Usage.objects.create(agency=a, job_id=job.pk, request_id=identifier)
    a.used += 1
    a.save(update_fields=["used", "month"])
    return ""


def next_due(frequency, now):
    if frequency == "monthly":
        year = now.year + int(now.month == 12)
        month = now.month % 12 + 1
        return now.replace(
            year=year,
            month=month,
            day=min(now.day, calendar.monthrange(year, month)[1]),
        )
    return now + timedelta(days={"daily": 1, "weekly": 7}[frequency])


@transaction.atomic
def schedule(pk, agency_id):
    Agency.objects.select_for_update().filter(pk=agency_id).first()
    now = timezone.now()
    site = (
        Site.objects.select_for_update()
        .filter(pk=pk, agency_id=agency_id, archived=False, due__lte=now)
        .first()
    )
    if site and site.frequency != "manual":
        error = enqueue(site)
        site.due = (
            next_due(site.frequency, now) if not error else now + timedelta(hours=1)
        )
        site.save(update_fields=["due"])


@transaction.atomic
def claim():
    pulse, _ = Pulse.objects.select_for_update().get_or_create(pk=1)
    pulse.save()
    now = timezone.now()
    running = Job.objects.filter(state="running")
    running.filter(Q(lease__lt=now) | Q(lease=None)).update(
        state="interrupted", finished=now
    )
    if running.exists():
        return None
    job = (
        Job.objects.select_for_update()
        .filter(state="queued")
        .order_by("created")
        .first()
    )
    if job:
        job.state = "running"
        job.started = now
        job.lease = now + timedelta(seconds=60)
        job.save()
    return job
