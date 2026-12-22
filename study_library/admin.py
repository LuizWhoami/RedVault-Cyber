from django.contrib import admin
from .models import StudyFolder, StudyNote


@admin.register(StudyFolder)
class StudyFolderAdmin(admin.ModelAdmin):
    list_display = ("name", "owner", "updated_at")
    search_fields = ("name", "owner__username")


@admin.register(StudyNote)
class StudyNoteAdmin(admin.ModelAdmin):
    list_display = ("title", "folder", "owner", "updated_at")
    list_filter = ("folder",)
    search_fields = ("title", "tags", "owner__username")
