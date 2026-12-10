"""Rotas do módulo de exportação Markdown e ZIP."""

from django.urls import path
from . import views

app_name = "exports"

urlpatterns = [
    path("machine/<slug:slug>/markdown/", views.export_machine_markdown_view, name="machine_markdown"),
    path("machine/<slug:slug>/zip/", views.export_machine_zip_view, name="machine_zip"),
]
