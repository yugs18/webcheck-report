"""New users either verify a new workspace or accept one email-bound invitation."""

import secrets
from datetime import timedelta

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import PasswordResetForm, UserCreationForm
from django.contrib.auth.models import User
from django.contrib.auth.views import PasswordResetView
from django.core import signing
from django.core.mail import send_mail
from django.db import transaction
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.views.decorators.http import require_POST

from .jobs import allowed
from .models import Agency, Invite, Membership


def digest(value):
    return salted_hmac("access", value, algorithm="sha256").hexdigest()


def workspace(request, roles=("owner", "admin", "member", "viewer"), lock=False):
    qs = Agency.objects.select_for_update() if lock else Agency.objects
    a = qs.filter(owner=request.user).first()
    role = "owner"
    if not a:
        member = get_object_or_404(Membership, user=request.user)
        a = get_object_or_404(qs, pk=member.agency_id)
        role = get_object_or_404(Membership, user=request.user, agency=a).role
    if role not in roles or a.suspended or not a.owner.is_active:
        raise Http404
    return a, role


class Signup(UserCreationForm):
    email = forms.EmailField()
    invitation = forms.CharField(
        required=False, max_length=100, widget=forms.PasswordInput
    )

    def clean_email(self):
        email = self.cleaned_data["email"].lower()
        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError("Use a different address or sign in.")
        return email


def register(request):
    form = Signup(request.POST if request.method == "POST" else None)
    if request.method == "POST":
        if not allowed("register:" + request.META.get("REMOTE_ADDR", ""), 5, 600):
            return HttpResponse(status=429)
        if form.is_valid():
            invite = form.cleaned_data["invitation"]
            email = form.cleaned_data["email"]
            with transaction.atomic():
                if invite:
                    entry = get_object_or_404(
                        Invite.objects.select_for_update(),
                        digest=digest(invite),
                        email=email,
                        expires__gt=timezone.now(),
                        agency__suspended=False,
                    )
                elif not settings.SIGNUP:
                    raise Http404
                user = form.save(commit=False)
                user.email = email
                user.is_active = bool(invite)
                user.save()
                if invite:
                    Membership.objects.create(
                        user=user, agency=entry.agency, role=entry.role
                    )
                    entry.delete()
                    return redirect("/login/")
                request.session["pending"] = user.pk
                code = signing.dumps([user.pk, email], salt="signup")
                send_mail(
                    "Confirm your WebCheck account",
                    "Enter this code in the verification form within one hour:\n"
                    + code,
                    None,
                    [email],
                )
            return redirect("/confirm/")
    return render(
        request,
        "account.html",
        {"form": form, "title": "Create account", "invite_only": not settings.SIGNUP},
    )


def confirm(request):
    if request.method == "POST":
        try:
            pk, email = signing.loads(
                request.POST.get("code", ""), salt="signup", max_age=3600
            )
        except signing.BadSignature:
            raise Http404 from None
        if request.session.get("pending") != pk:
            raise Http404
        with transaction.atomic():
            user = get_object_or_404(
                User.objects.select_for_update(of=("self",)),
                pk=pk,
                email=email,
                is_active=False,
                agency=None,
                membership=None,
            )
            Agency.objects.create(owner=user)
            user.is_active = True
            user.save()
            return redirect("/login/")
    return render(request, "account.html", {"title": "Confirm email", "confirm": True})


class Reset(PasswordResetView):
    form_class = PasswordResetForm
    template_name = "account.html"
    extra_context = {"title": "Reset password"}
    email_template_name = "reset.txt"
    success_url = "/login/"

    def post(self, request, *args, **kwargs):
        if not allowed("reset:" + request.META.get("REMOTE_ADDR", ""), 5, 600):
            return HttpResponse(status=429)
        return super().post(request, *args, **kwargs)


@login_required
@require_POST
@transaction.atomic
def team(request):
    a, _ = workspace(request, ("owner",), True)
    op = request.POST.get("action")
    role = request.POST.get("role")
    if not allowed("team:" + str(a.pk), 12, 600):
        return HttpResponse(status=429)
    if op in ("invite", "role") and role not in ("admin", "member", "viewer"):
        raise Http404
    if op == "invite":
        try:
            email = forms.EmailField().clean(request.POST.get("email")).lower()
        except forms.ValidationError:
            raise Http404 from None
        code = secrets.token_urlsafe(32)
        Invite.objects.create(
            agency=a,
            role=role,
            email=email,
            digest=digest(code),
            expires=timezone.now() + timedelta(days=2),
        )
        send_mail(
            "WebCheck invitation",
            "Register with this address and invitation code within 48 hours:\n" + code,
            None,
            [email],
        )
        messages.info(request, "Invitation sent to your configured mail service.")
    else:
        pk = request.POST.get("id", "")
        if not pk.isdecimal() or len(pk) > 18:
            raise Http404
        if op == "revoke":
            get_object_or_404(a.invite_set, pk=pk).delete()
        else:
            m = get_object_or_404(a.membership_set, pk=pk)
            if op == "remove":
                m.delete()
            elif op == "role":
                m.role = role
                m.save()
            else:
                raise Http404
    return redirect("/?view=Team")


@login_required
@require_POST
def delete_account(request):
    """Require reauthentication and explicit confirmation before cascading removal."""
    from django.contrib.auth import logout

    if not allowed("delete:" + str(request.user.pk), 4, 600):
        return HttpResponse(status=429)
    if request.POST.get("confirmation") != "DELETE" or not request.user.check_password(
        request.POST.get("password", "")
    ):
        return HttpResponse("Check your password and confirmation.", status=403)
    with transaction.atomic():
        a, _ = workspace(request, ("owner",), True)
        if (
            a.membership_set.exists()
            or a.site_set.filter(job__state__in=["running", "queued"]).exists()
        ):
            return HttpResponse(
                "Remove members and finish assessments before deleting.", status=409
            )
        user = request.user
        logout(request)
        user.delete()
    return redirect("/login/")


@login_required
@require_POST
def data_export(request):
    """Owner-only pageless data archive streamed one line per record."""
    import json

    from django.http import StreamingHttpResponse

    from .models import Job

    a, _ = workspace(request, ("owner",))
    if not allowed("archive:" + str(a.pk), 2, 3600):
        return HttpResponse(status=429)

    def rows():
        yield (
            json.dumps(
                {
                    "agency": a.name,
                    "contact": a.contact,
                    "plan": a.plan,
                    "footer": a.footer,
                    "color": a.color,
                }
            )
            + "\n"
        )
        for label, query in [
            (
                "site",
                a.site_set.values(
                    "id", "url", "label", "notes", "tags", "archived", "frequency"
                ),
            ),
            (
                "assessment",
                Job.objects.filter(site__agency=a).values(
                    "id", "site_id", "created", "state", "report"
                ),
            ),
            ("usage", a.usage_set.values("job_id", "created")),
        ]:
            for item in query.iterator(chunk_size=25):
                yield json.dumps({label: item}, default=str) + "\n"

    return StreamingHttpResponse(
        rows(),
        content_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="workspace.ndjson"'},
    )
