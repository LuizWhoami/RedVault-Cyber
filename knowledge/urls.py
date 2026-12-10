"""Rotas da Knowledge Base."""

from django.urls import path
from . import views

app_name = "knowledge"

urlpatterns = [
    path("", views.knowledge_home_view, name="home"),
    path("tools/<slug:slug>/", views.tool_detail_view, name="tool_detail"),
    path("tools/<int:tool_id>/favorite/", views.toggle_favorite_tool_view, name="toggle_favorite_tool"),
    path("commands/<int:command_id>/favorite/", views.toggle_favorite_command_view, name="toggle_favorite_command"),
    path("techniques/<int:technique_id>/studied/", views.toggle_studied_technique_view, name="toggle_studied_technique"),
    path("custom/tools/create/", views.create_custom_tool_view, name="create_custom_tool"),
    path("custom/tools/<int:tool_id>/delete/", views.delete_custom_tool_view, name="delete_custom_tool"),
    path("custom/commands/create/", views.create_custom_command_view, name="create_custom_command"),
    path("custom/commands/<int:command_id>/delete/", views.delete_custom_command_view, name="delete_custom_command"),
    path("custom/techniques/create/", views.create_custom_technique_view, name="create_custom_technique"),
    path("custom/techniques/<int:technique_id>/delete/", views.delete_custom_technique_view, name="delete_custom_technique"),
]
