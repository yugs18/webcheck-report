import logging
from datetime import timedelta
from io import BytesIO
from urllib.parse import urlsplit

from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import LoginView
from django.core.paginator import Paginator
from django.db import transaction
from django.http import Http404, HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.views.decorators.http import require_GET, require_POST
from PIL import Image

from webcheck.pdf import render as pdf
from webcheck.probe import target

from .models import Agency, Cooldown, Job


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
        response = self.get_response(request)
        response["Cache-Control"] = "private, no-store"
        response["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        )
        return response


@transaction.atomic
def allowed(key, limit, seconds):
    now = timezone.now()
    Cooldown.objects.filter(until__lte=now).delete()
    row, _ = Cooldown.objects.get_or_create(
        key=salted_hmac("rate", key, algorithm="sha256").hexdigest(),
        defaults={"until": now + timedelta(seconds=seconds)},
    )
    if row.hits >= limit:
        return False
    row.hits += 1
    row.save()
    return True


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


def month():
    return timezone.now().strftime("%Y-%m")


@login_required
@require_GET
def home(request):
    agency, _ = Agency.objects.get_or_create(owner=request.user)
    history = Job.objects.filter(site__agency=agency).select_related("site")
    return render(
        request,
        "home.html",
        {
            "agency": agency,
            "sites": agency.site_set.all().order_by("id"),
            "history": Paginator(history, 12).get_page(request.GET.get("page")),
            "brand": Branding(instance=agency),
            "usage": agency.used if agency.month == month() else 0,
        },
    )


@login_required
@require_POST
@transaction.atomic
def change(request):
    a = get_object_or_404(Agency, owner=request.user)
    op = request.POST.get("action")
    if not allowed(f"edit:{a.pk}", 40, 60):
        return HttpResponse(status=429)

    def error(text):
        messages.error(request, text)
        return redirect("/")

    if op == "add":
        if a.site_set.count() >= a.sites:
            return error("Website limit reached.")
        try:
            url = target(request.POST.get("url", ""))
        except ValueError:
            return error(
                "Enter a public HTTP(S) URL without credentials, query, fragment or custom port."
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
        site = get_object_or_404(a.site_set, pk=pk)
        if op == "remove":
            if site.job_set.filter(state="running").exists():
                return error("Wait for the running scan to finish.")
            site.delete()
        else:
            if not a.approval_set.filter(host=urlsplit(site.url).hostname).exists():
                return error("This host needs operator approval before scanning.")
            if a.month != month():
                a.month = month()
                a.used = 0
            if a.used >= a.quota:
                return error("Monthly scan quota reached.")
            if site.job_set.filter(state__in=["running", "queued"]).exists():
                return error("Scan pending.")
            if not allowed("host:" + str(urlsplit(site.url).hostname), 1, 60):
                return error("Target cooldown: retry in a minute.")
            job = Job.objects.create(site=site)
            a.used += 1
            a.save()
            logging.warning("queued %s", job.pk)
    else:
        raise Http404
    logging.warning("owner=%s action=%s", a.owner_id, op)
    return redirect("/")


@login_required
@require_GET
def download(request, pk, kind):
    job = get_object_or_404(
        Job, pk=pk, site__agency__owner=request.user, report__isnull=False
    )
    if kind not in ("json", "pdf"):
        raise Http404
    if not allowed("export:" + str(request.user.pk), 30, 60):
        return HttpResponse(status=429)
    brand = job.site.agency
    response = (
        JsonResponse(
            {
                **job.report,
                "agency": {
                    k: getattr(brand, k) for k in ("name", "contact", "footer", "color")
                },
            }
        )
        if kind == "json"
        else HttpResponse(pdf(job.report, brand), content_type="application/pdf")
    )
    response["Content-Disposition"] = f'attachment; filename="review-{pk}.{kind}"'
    logging.warning("export owner=%s job=%s", request.user.pk, pk)
    return response
