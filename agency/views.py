import logging
import secrets
import uuid
from datetime import timedelta
from io import BytesIO
from urllib.parse import urlsplit

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import LoginView
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import OuterRef, Q, Subquery
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST
from PIL import Image

from webcheck.local_target import is_loopback_host
from webcheck.probe import target

from .accounts import workspace
from .jobs import allowed, enqueue, month
from .models import Agency, Job, Pulse


class Policy:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.method == "POST" and (
            not request.META.get("CONTENT_LENGTH", "").isdigit()
            or len(request.META["CONTENT_LENGTH"]) > 8
            or int(request.META["CONTENT_LENGTH"]) > 180000
        ):
            return HttpResponse(status=413)
        request.nonce = secrets.token_urlsafe(18)
        response = self.get_response(request)
        response["Cache-Control"] = "private, no-store"
        response["Content-Security-Policy"] = (
            f"default-src 'none'; script-src 'nonce-{request.nonce}'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
        return response


class Login(LoginView):
    template_name = "login.html"

    def post(self, request, *args, **kwargs):
        if not allowed(
            "ip:" + request.META.get("REMOTE_ADDR", ""), 20, 300
        ) or not allowed(
            "user:" + request.POST.get("username", "").strip().casefold(), 6, 300
        ):
            return HttpResponse("Try again later.", status=429)
        return super().post(request, *args, **kwargs)


class Branding(forms.ModelForm):
    image = forms.FileField(required=False, label="Logo · PNG, 512 × 512 max, 128 KiB")
    clear = forms.BooleanField(required=False, label="Remove logo")

    class Meta:
        model = Agency
        fields = ["name", "contact", "footer", "color"]
        widgets = {"color": forms.TextInput(attrs={"type": "color"})}

    def clean_image(self):
        file = self.cleaned_data.get("image")
        if not file:
            return None
        if file.size > 131072:
            raise forms.ValidationError("Logo too large.")
        try:
            with Image.open(file, formats=["PNG"]) as image:
                if max(image.size) > 512 or getattr(image, "is_animated", False):
                    raise ValueError
                out = BytesIO()
                image.convert("RGB").save(out, "PNG")
                return out.getvalue()
        except (Image.DecompressionBombError, OSError, ValueError, SyntaxError) as exc:
            raise forms.ValidationError("Choose a small static PNG.") from exc


@login_required
@require_GET
def home(request):
    agency, role = workspace(request)
    view = request.GET.get("view", "Overview")
    nav = [
        "Overview",
        "Websites",
        "Assessments",
        "Reports",
        "Monitoring",
        "Branding",
        "Team",
        "Settings",
    ]
    if (
        view not in nav
        or view in ("Team", "Settings")
        and role != "owner"
        or view == "Branding"
        and role not in ("owner", "admin")
    ):
        raise Http404
    latest = Job.objects.filter(site_id=OuterRef("pk")).order_by("-created")
    sites = list(
        agency.site_set.annotate(latest=Subquery(latest.values("pk")[:1])).order_by(
            "-pk"
        )
    )
    jobs = (
        Job.objects.filter(
            site__agency=agency, pk__in=[site.latest for site in sites if site.latest]
        )
        .defer("branding")
        .in_bulk()
    )
    verified = set(
        agency.approval_set.filter(
            Q(valid_until=None) | Q(valid_until__gt=timezone.now())
        ).values_list("host", flat=True)
    )
    scores = []
    query = request.GET.get("q", "").casefold()[:100]
    selected = None
    for site in sites:
        site.job = jobs.get(site.latest)
        site.host = urlsplit(site.url).hostname
        # Loopback hosts are pre-authorized in local mode: WEBCHECK_LOCAL=1
        # plus the explicit add-form checkbox is the operator's approval, and
        # DNS TXT challenges do not exist for localhost.
        site.verified = site.host in verified or (
            settings.LOCAL and is_loopback_host(site.host or "")
        )
        site.key = uuid.uuid4()
        if str(site.pk) == request.GET.get("site"):
            selected = site
        if (
            not site.archived
            and site.job
            and site.job.report
            and site.job.report["score"] is not None
        ):
            scores.append(site.job.report["score"])
    history = (
        Job.objects.filter(site__agency=agency)
        .select_related("site")
        .defer("branding", "site__agency__logo")
    )
    pending = history.filter(state__in=["queued", "running"]).exists()
    if selected:
        history = history.filter(site=selected)
    if view == "Reports":
        history = history.filter(report__isnull=False)
    return render(
        request,
        "home.html",
        {
            "agency": agency,
            "role": role,
            "edit": role in ("admin", "owner"),
            "view": view,
            "nav": nav,
            "total": len(sites),
            "verified": sum(s.verified for s in sites),
            "average": round(sum(scores) / len(scores)) if scores else None,
            "selected": selected,
            "query": query,
            "pending": pending,
            "online": Pulse.objects.filter(
                updated__gt=timezone.now() - timedelta(seconds=90)
            ).exists(),
            "sites": [
                s for s in sites if query in f"{s.url} {s.label} {s.tags}".casefold()
            ],
            "history": Paginator(history, 12).get_page(request.GET.get("page")),
            "brand": Branding(instance=agency),
            "usage": agency.used if agency.month == month() else 0,
            "sharing": settings.SHARING,
            "local_targets": settings.LOCAL,
        },
    )


@login_required
@require_POST
@transaction.atomic
def change(request):
    op = request.POST.get("action")
    roles = ("owner", "admin", "member") if op == "scan" else ("owner", "admin")
    a, role = workspace(request, roles, True)
    if op == "notify" and role == "owner":
        a.notify = "notify" in request.POST and bool(a.owner.email)
        a.save(update_fields=["notify"])
        return redirect("/?view=Settings")
    if not allowed(f"edit:{a.pk}", 40, 60):
        return HttpResponse(status=429)

    def error(text):
        messages.error(request, text)
        return redirect("/")

    if op == "add":
        if a.site_set.count() >= a.sites:
            return error("Website limit reached.")
        raw_url = request.POST.get("url", "")
        allow_local = request.POST.get("local") == "1"
        # Loopback targets exist only in local mode (WEBCHECK_LOCAL=1). A
        # forged checkbox post in a hosted deployment is a hard 404, so the
        # hosted destination policy can never be widened from a form field.
        if allow_local and not settings.LOCAL:
            raise Http404
        try:
            url = target(raw_url, allow_local=allow_local)
        except ValueError:
            if allow_local:
                return error(
                    "Enter a public HTTP(S) URL, or with the local option a "
                    "loopback address (127.0.0.1, localhost or ::1). Public "
                    "targets allow no credentials, query, fragment or custom port."
                )
            return error(
                "Enter a public HTTP(S) URL without credentials, query, fragment "
                "or custom port. For your own development server, enable the "
                "local option."
            )
        if not a.site_set.get_or_create(url=url)[1]:
            return error("Already in portfolio.")
    elif op == "brand":
        form = Branding(request.POST, request.FILES, instance=a)
        if not form.is_valid():
            return error("Invalid branding. Check field lengths, color and PNG limits.")
        if form.cleaned_data["clear"]:
            a.logo = b""
        elif form.cleaned_data["image"]:
            a.logo = form.cleaned_data["image"]
        form.save()
    elif op in ("scan", "remove"):
        pk = request.POST.get("site", "")
        if not pk.isdecimal() or len(pk) > 18:
            raise Http404
        site = get_object_or_404(a.site_set.select_for_update(), pk=pk)
        if op == "remove":
            site.job_set.filter(state="queued").update(
                state="cancelled", finished=timezone.now()
            )
            if (
                site.job_set.select_for_update()
                .filter(state__in=["running", "queued"])
                .exists()
            ):
                return error("Wait for the running scan to finish.")
            site.delete()
        else:
            reason = enqueue(site, request.POST.get("request_id"))
            if reason:
                return error(reason)
    else:
        raise Http404
    logging.warning("owner=%s action=%s", a.owner_id, op)
    return redirect("/")
