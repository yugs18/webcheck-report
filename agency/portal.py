import base64
import csv
import logging
import secrets
from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import DatabaseError, connection, transaction
from django.db.models import F
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from webcheck.evidence import compare
from webcheck.pdf import render as pdf

from .accounts import digest, workspace
from .jobs import allowed, approved, next_due
from .models import Job, Pulse, Share, Site


def live(request):
    return JsonResponse({"live": True})


def ready(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
        healthy = Pulse.objects.filter(
            updated__gt=timezone.now() - timedelta(seconds=90)
        ).exists()
    except DatabaseError:
        healthy = False
    return JsonResponse({"ready": healthy}, status=200 if healthy else 503)


@login_required
@require_POST
def manage(request, pk):
    a, role = workspace(request, ("owner", "admin", "member"))
    op = request.POST.get("action")
    if role == "member" and op != "cancel":
        raise Http404
    site = get_object_or_404(Site, pk=pk, agency=a)
    host = urlsplit(site.url).hostname
    if not allowed("settings:" + str(a.pk), 30, 60):
        return HttpResponse(status=429)
    now = timezone.now()
    valid = False
    if op == "verify" and site.challenge and site.expires > now:
        if not allowed("txt:" + str(site.pk), 4, 300):
            return HttpResponse(status=429)
        try:
            records = dns.resolver.resolve(
                "_webcheck." + host + ".", "TXT", search=False, lifetime=3
            )
            valid = any(b"".join(r.strings) == site.challenge.encode() for r in records)
        except (dns.exception.DNSException, OSError, ValueError):
            valid = False
    with transaction.atomic():
        a, role = workspace(
            request,
            ("owner", "admin", "member") if op == "cancel" else ("owner", "admin"),
            True,
        )
        old = site.challenge
        site = get_object_or_404(Site.objects.select_for_update(), pk=pk, agency=a)
        if op == "cancel":
            site.job_set.filter(state="queued").update(state="cancelled", finished=now)
        elif op == "challenge":
            if len(host) > 240 or ":" in host or host.split(".")[-1].isdigit():
                messages.error(
                    request, "Use operator approval for IPs or long hostnames."
                )
            else:
                site.challenge = secrets.token_urlsafe(32)
                site.expires = now + timedelta(hours=24)
        elif op == "verify":
            if valid and old == site.challenge and site.expires > timezone.now():
                a.approval_set.update_or_create(
                    host=host, defaults={"valid_until": now + timedelta(days=30)}
                )
                site.challenge = ""
                messages.success(request, "Verified for 30 days.")
            else:
                messages.error(
                    request,
                    "TXT not confirmed. Check the value and allow for DNS propagation, or generate a new code.",
                )
        elif op == "revoke":
            a.approval_set.filter(host=host).delete()
            a.site_set.update(challenge="", expires=None)
            site.challenge = ""
        elif op == "archive":
            if site.job_set.filter(state__in=["queued", "running"]).exists():
                messages.error(request, "Finish or cancel active assessments first.")
            else:
                site.archived = not site.archived
                site.frequency = "manual"
                site.due = None
        elif op == "update":
            for field, size in [("label", 64), ("tags", 100), ("notes", 500)]:
                setattr(site, field, request.POST.get(field, "")[:size])
            freq = request.POST.get("frequency", "manual")
            if freq not in ("manual", "daily", "weekly", "monthly"):
                raise Http404
            if freq != "manual" and (not approved(site) or site.archived):
                messages.error(
                    request, "Verify and activate this site before scheduling."
                )
            elif freq != site.frequency:
                site.frequency = freq
                site.due = next_due(freq, now) if freq != "manual" else None
        else:
            raise Http404
        site.save()
        logging.warning("site=%s actor=%s op=%s", pk, request.user.pk, op)
    return redirect("/?view=Websites&site=" + str(site.pk))


def export(job, kind):
    brand = job.site.agency
    if job.branding:
        brand = SimpleNamespace(
            **{**job.branding, "logo": base64.b64decode(job.branding["logo"])}
        )
    if kind == "json":
        response = JsonResponse(
            {
                **job.report,
                "agency": {
                    k: getattr(brand, k) for k in ("name", "contact", "footer", "color")
                },
            }
        )
    elif kind in ("pdf", "summary"):
        response = HttpResponse(
            pdf(job.report, brand, summary=kind == "summary"),
            content_type="application/pdf",
        )
        kind = "pdf"
    elif kind == "csv":
        response = HttpResponse(content_type="text/csv")
        writer = csv.writer(response)
        keys = ["name", "state", "severity", "evidence", "remediation"]
        writer.writerow(keys)
        for r in job.report["checks"]:
            writer.writerow(["'" + str(r.get(k, "")) for k in keys])
    else:
        raise Http404
    response["Content-Disposition"] = f'attachment; filename="review-{job.pk}.{kind}"'
    return response


@login_required
@require_GET
def download(request, pk, kind):
    a, role = workspace(request)
    job = get_object_or_404(Job, pk=pk, site__agency=a, report__isnull=False)
    if not allowed("export:" + str(request.user.pk), 30, 60):
        return HttpResponse(status=429)
    if kind == "html":
        prior = job.site.job_set.filter(report__isnull=False, created__lt=job.created)
        if request.GET.get("previous"):
            import uuid

            try:
                before = get_object_or_404(prior, pk=uuid.UUID(request.GET["previous"]))
            except ValueError:
                raise Http404 from None
        else:
            before = prior.first()
        return render(
            request,
            "detail.html",
            {
                "agency": a,
                "nav": [
                    "Overview",
                    "Websites",
                    "Assessments",
                    "Reports",
                    "Monitoring",
                    "Branding",
                    "Team",
                    "Settings",
                ],
                "edit": role in ("owner", "admin"),
                "role": role,
                "job": job,
                "previous": prior[:25],
                "diff": compare(before.report, job.report) if before else None,
                "sharing": settings.SHARING and role in ("owner", "admin"),
                "view": "Reports",
            },
        )
    return export(job, kind)


@login_required
@require_POST
def share(request, pk):
    if not settings.SHARING:
        raise Http404
    a, _ = workspace(request, ("owner", "admin"))
    job = get_object_or_404(Job, pk=pk, site__agency=a, report__isnull=False)
    if request.POST.get("revoke"):
        job.share_set.all().delete()
        return redirect(f"/report/{pk}.html")
    if not allowed("share:" + str(a.pk), 5, 60):
        return HttpResponse(status=429)
    token = secrets.token_urlsafe(32)
    job.share_set.create(
        digest=digest(token),
        expires=timezone.now() + timedelta(days=2),
        downloads="downloads" in request.POST,
    )
    return render(
        request,
        "access.html",
        {"link": request.build_absolute_uri("/access/") + "#" + token},
    )


def access(request):
    if not settings.SHARING:
        raise Http404
    ctx = {}
    if request.method == "POST":
        if not allowed("access:" + request.META.get("REMOTE_ADDR", ""), 30, 60):
            return HttpResponse(status=429)
        item = get_object_or_404(
            Share,
            digest=digest(request.POST.get("code", "")),
            expires__gt=timezone.now(),
            job__site__agency__suspended=False,
            job__site__agency__owner__is_active=True,
        )
        Share.objects.filter(pk=item.pk).update(views=F("views") + 1)
        if "pdf" in request.POST:
            if not item.downloads:
                raise Http404
            return export(item.job, "pdf")
        ctx = {"job": item.job, "downloads": item.downloads}
    response = render(request, "access.html", ctx)
    response["X-Robots-Tag"] = "noindex, nofollow"
    return response
