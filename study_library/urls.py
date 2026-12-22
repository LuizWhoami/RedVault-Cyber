from django.urls import path
from . import views

app_name = "study_library"

urlpatterns = [
    path("", views.library_home_view, name="home"),
    path("folders/create/", views.create_folder_view, name="create_folder"),
    path("folders/<int:folder_id>/edit/", views.edit_folder_view, name="edit_folder"),
    path("folders/<int:folder_id>/delete/", views.delete_folder_view, name="delete_folder"),
    path("notes/new/", views.note_create_view, name="note_create"),
    path("notes/<int:note_id>/", views.note_detail_view, name="note_detail"),
    path("notes/<int:note_id>/edit/", views.note_edit_view, name="note_edit"),
    path("notes/<int:note_id>/delete/", views.note_delete_view, name="note_delete"),
]
