"""Rotas do Pentest Workspace."""

from django.urls import path
from . import views

app_name = "workspace"

urlpatterns = [
    path("<slug:slug>/", views.workspace_detail_view, name="home"),
    path("<slug:slug>/stages/<int:stage_id>/", views.workspace_detail_view, name="stage_detail"),
    path("<slug:slug>/stages/<int:stage_id>/save/", views.save_stage_view, name="save_stage"),
    path(
        "<slug:slug>/stages/<int:stage_id>/toggle-done/",
        views.toggle_stage_completed_view,
        name="toggle_stage_completed",
    ),
    path("<slug:slug>/stages/add/", views.add_stage_view, name="add_stage"),
    path("<slug:slug>/stages/<int:stage_id>/delete/", views.delete_stage_view, name="delete_stage"),
    path(
        "<slug:slug>/stages/<int:stage_id>/move/<str:direction>/",
        views.move_stage_view,
        name="move_stage",
    ),
    path(
        "<slug:slug>/stages/<int:stage_id>/checklist/add/",
        views.add_checklist_item_view,
        name="add_checklist_item",
    ),
    path(
        "<slug:slug>/stages/<int:stage_id>/checklist/<int:item_id>/toggle/",
        views.toggle_checklist_item_view,
        name="toggle_checklist_item",
    ),
    path(
        "<slug:slug>/stages/<int:stage_id>/checklist/<int:item_id>/delete/",
        views.delete_checklist_item_view,
        name="delete_checklist_item",
    ),
    path(
        "<slug:slug>/stages/<int:stage_id>/insert-command/<int:command_id>/",
        views.insert_kb_command_view,
        name="insert_kb_command",
    ),
]
