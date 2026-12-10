"""Roteamento principal do RedVault."""

from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/", include("accounts.urls")),
    path("knowledge/", include("knowledge.urls")),
    path("ctf/", include("ctf.urls")),
    path("workspace/", include("workspace.urls")),
    path("evidence/", include("evidence.urls")),
    path("exports/", include("exports.urls")),
    path("", include("core.urls")),
]
