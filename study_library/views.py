from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST
from .forms import StudyFolderForm, StudyNoteForm
from .models import StudyFolder, StudyNote


@login_required
def library_home_view(request):
    folders = StudyFolder.objects.filter(owner=request.user).annotate(note_count=Count("notes"))
    selected_folder_id = request.GET.get("folder", "").strip()
    query = request.GET.get("q", "").strip()

    notes_qs = StudyNote.objects.filter(owner=request.user).select_related("folder")
    selected_folder = None

    if selected_folder_id.isdigit():
        selected_folder = StudyFolder.objects.filter(owner=request.user, pk=int(selected_folder_id)).first()
        if selected_folder:
            notes_qs = notes_qs.filter(folder=selected_folder)

    if query:
        notes_qs = notes_qs.filter(
            Q(title__icontains=query)
            | Q(tags__icontains=query)
            | Q(markdown_content__icontains=query)
        )

    context = {
        "page_title": "Biblioteca de Estudos",
        "active_nav": "study_library",
        "folders": folders,
        "selected_folder": selected_folder,
        "notes": notes_qs,
        "query": query,
        "folder_form": StudyFolderForm(),
    }
    return render(request, "study_library/index.html", context)


@login_required
@require_POST
def create_folder_view(request):
    form = StudyFolderForm(request.POST)
    if form.is_valid():
        folder = form.save(commit=False)
        folder.owner = request.user
        folder.save()
        messages.success(request, f"Pasta '{folder.name}' criada.")
    else:
        messages.error(request, "Verifique os dados da pasta.")
    return redirect("study_library:home")


@login_required
@require_POST
def edit_folder_view(request, folder_id):
    folder = get_object_or_404(StudyFolder, pk=folder_id, owner=request.user)
    form = StudyFolderForm(request.POST, instance=folder)
    if form.is_valid():
        form.save()
        messages.success(request, f"Pasta '{folder.name}' atualizada.")
    else:
        messages.error(request, "Nao foi possivel atualizar a pasta.")
    return redirect("study_library:home")


@login_required
@require_POST
def delete_folder_view(request, folder_id):
    folder = get_object_or_404(StudyFolder, pk=folder_id, owner=request.user)
    name = folder.name
    folder.delete()
    messages.success(request, f"Pasta '{name}' excluida (notas mantidas sem pasta).")
    return redirect("study_library:home")


@login_required
def note_create_view(request):
    initial = {}
    folder_param = request.GET.get("folder", "").strip()
    if folder_param.isdigit():
        folder = StudyFolder.objects.filter(owner=request.user, pk=int(folder_param)).first()
        if folder:
            initial["folder"] = folder.pk

    if request.method == "POST":
        form = StudyNoteForm(request.POST, user=request.user)
        if form.is_valid():
            note = form.save(commit=False)
            note.owner = request.user
            note.save()
            messages.success(request, f"Nota '{note.title}' salva.")
            return redirect("study_library:note_detail", note_id=note.pk)
        messages.error(request, "Verifique os campos da nota.")
    else:
        form = StudyNoteForm(user=request.user, initial=initial)

    return render(
        request,
        "study_library/note_form.html",
        {"form": form, "is_edit": False, "note": None},
    )


@login_required
def note_detail_view(request, note_id):
    note = get_object_or_404(StudyNote.objects.select_related("folder"), pk=note_id, owner=request.user)
    return render(request, "study_library/note_detail.html", {"note": note})


@login_required
def note_edit_view(request, note_id):
    note = get_object_or_404(StudyNote, pk=note_id, owner=request.user)
    if request.method == "POST":
        form = StudyNoteForm(request.POST, instance=note, user=request.user)
        if form.is_valid():
            form.save()
            messages.success(request, f"Nota '{note.title}' atualizada.")
            return redirect("study_library:note_detail", note_id=note.pk)
        messages.error(request, "Verifique os campos da nota.")
    else:
        form = StudyNoteForm(instance=note, user=request.user)

    return render(
        request,
        "study_library/note_form.html",
        {"form": form, "is_edit": True, "note": note},
    )


@login_required
@require_POST
def note_delete_view(request, note_id):
    note = get_object_or_404(StudyNote, pk=note_id, owner=request.user)
    title = note.title
    note.delete()
    messages.success(request, f"Nota '{title}' excluida.")
    return redirect("study_library:home")
