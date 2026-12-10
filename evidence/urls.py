"""Rotas do Modulo de Evidencias."""

from django.urls import path
from . import views

app_name = "evidence"

urlpatterns = [
    path("machine/<slug:slug>/", views.evidence_gallery_view, name="gallery"),
    path("machine/<slug:slug>/upload/", views.upload_evidence_view, name="upload"),
    path("files/<int:evidence_id>/", views.serve_private_evidence_view, name="serve_file"),
    path("files/<int:evidence_id>/delete/", views.delete_evidence_view, name="delete"),
]
