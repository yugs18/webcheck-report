from django.contrib.auth.views import (
    LogoutView,
    PasswordChangeView,
    PasswordResetConfirmView,
)
from django.urls import path

from .accounts import Reset, confirm, data_export, delete_account, register, team
from .portal import access, download, live, manage, ready, share
from .views import Login, change, home

urlpatterns = [
    path("delete/", delete_account),
    path("export/", data_export),
    path("live/", live),
    path("ready/", ready),
    path("register/", register),
    path("confirm/", confirm),
    path("team/", team),
    path(
        "password/",
        PasswordChangeView.as_view(template_name="account.html", success_url="/"),
    ),
    path("reset/", Reset.as_view()),
    path(
        "reset/<uidb64>/<token>/",
        PasswordResetConfirmView.as_view(
            template_name="account.html", success_url="/login/"
        ),
        name="reset-confirm",
    ),
    path("site/<int:pk>/", manage),
    path("share/<uuid:pk>/", share),
    path("access/", access),
    path("", home),
    path("login/", Login.as_view()),
    path("logout/", LogoutView.as_view()),
    path("change/", change),
    path("report/<uuid:pk>.<str:kind>", download),
]
