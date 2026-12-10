"""Rotas do CTF Manager."""

from django.urls import path
from . import views

app_name = "ctf"

urlpatterns = [
    path("", views.ctf_home_view, name="home"),
    path("platforms/create/", views.create_platform_view, name="create_platform"),
    path("platforms/<int:platform_id>/delete/", views.delete_platform_view, name="delete_platform"),
    path("machines/create/", views.create_machine_view, name="create_machine"),
    path("machines/<slug:slug>/", views.machine_detail_view, name="machine_detail"),
    path("machines/<slug:slug>/delete/", views.delete_machine_view, name="delete_machine"),
    path("machines/<slug:slug>/status/", views.quick_status_view, name="quick_status"),
]
