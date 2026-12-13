from django.contrib.auth.views import LogoutView
from django.urls import path

from .views import Login, change, download, home

urlpatterns = [
    path("", home),
    path("login/", Login.as_view()),
    path("logout/", LogoutView.as_view()),
    path("change/", change),
    path("report/<uuid:pk>.<str:kind>", download),
]
