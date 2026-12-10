"""Views do Modulo de Evidencias com controle de acesso autenticado e anti-IDOR."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ValidationError
from django.http import FileResponse, Http404, HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST
from ctf.models import Machine
from workspace.models import WorkspaceStage
from .forms import EvidenceUploadForm
from .models import EvidenceItem
from .storage import resolve_private_evidence_path, save_private_evidence_file


@login_required
def evidence_gallery_view(request: HttpRequest, slug: str) -> HttpResponse:
    """Exibe a galeria de evidencias e formulario de envio da maquina do usuario."""
    machine = get_object_or_404(
        Machine.objects.select_related("platform"),
        owner=request.user,
        slug=slug,
    )
    WorkspaceStage.ensure_default_stages(machine)

    category_filter = request.GET.get("category", "").strip()
    stage_filter = request.GET.get("stage", "").strip()

    evidences_qs = EvidenceItem.objects.filter(machine=machine).select_related("stage")
    if category_filter:
        evidences_qs = evidences_qs.filter(category=category_filter)
    if stage_filter.isdigit():
        evidences_qs = evidences_qs.filter(stage_id=int(stage_filter))

    upload_form = EvidenceUploadForm(
        machine,
        initial={"captured_at": timezone.localtime(timezone.now()).strftime("%Y-%m-%dT%H:%M")},
    )

    context = {
        "page_title": f"Evidencias — {machine.name}",
        "breadcrumbs": [
            {"label": "RedVault", "url": "/"},
            {"label": "CTF Manager", "url": "/ctf/"},
            {"label": machine.name, "url": f"/ctf/machines/{machine.slug}/"},
            {"label": "Evidencias", "url": None},
        ],
        "active_nav": "ctf",
        "machine": machine,
        "evidences": evidences_qs,
        "upload_form": upload_form,
        "categories": EvidenceItem.CATEGORY_CHOICES,
        "stages": WorkspaceStage.objects.filter(machine=machine).order_by("order", "id"),
        "category_filter": category_filter,
        "stage_filter": stage_filter,
    }
    return render(request, "evidence/gallery.html", context)


@require_POST
@login_required
def upload_evidence_view(request: HttpRequest, slug: str) -> HttpResponse:
    """Valida e armazena uma nova evidencia privada para a maquina do usuario."""
    machine = get_object_or_404(Machine, owner=request.user, slug=slug)
    WorkspaceStage.ensure_default_stages(machine)

    form = EvidenceUploadForm(machine, request.POST, request.FILES)
    if not form.is_valid():
        messages.error(request, "Verifique os campos e o arquivo enviado.")
        return redirect("evidence:gallery", slug=machine.slug)

    uploaded_file = form.cleaned_data["file"]
    try:
        stored = save_private_evidence_file(uploaded_file, machine.id)
    except ValidationError as exc:
        messages.error(request, "; ".join(exc.messages))
        return redirect("evidence:gallery", slug=machine.slug)

    evidence = form.save(commit=False)
    evidence.machine = machine
    evidence.storage_filename = stored["storage_filename"]
    evidence.mime_type = stored["mime_type"]
    evidence.file_size = stored["file_size"]
    evidence.is_image = stored["is_image"]
    if not evidence.captured_at:
        evidence.captured_at = timezone.now()
    evidence.save()

    messages.success(request, "Evidencia armazenada com seguranca.")
    return redirect("evidence:gallery", slug=machine.slug)


@login_required
def serve_private_evidence_view(request: HttpRequest, evidence_id: int) -> HttpResponse:
    """Serve uma evidencia privada somente ao proprietario autenticado da maquina."""
    evidence = get_object_or_404(
        EvidenceItem.objects.select_related("machine"),
        pk=evidence_id,
        machine__owner=request.user,
    )

    try:
        file_path = resolve_private_evidence_path(evidence.machine_id, evidence.storage_filename)
    except ValidationError as exc:
        raise Http404("Arquivo nao encontrado.") from exc

    if not file_path.exists() or not file_path.is_file():
        raise Http404("Arquivo nao encontrado.")

    as_attachment = request.GET.get("download") == "1"
    response = FileResponse(
        open(file_path, "rb"),
        as_attachment=as_attachment,
        filename=evidence.storage_filename if as_attachment else None,
        content_type=evidence.mime_type or "application/octet-stream",
    )
    response["X-Content-Type-Options"] = "nosniff"
    return response


@require_POST
@login_required
def delete_evidence_view(request: HttpRequest, evidence_id: int) -> HttpResponse:
    """Remove uma evidencia do banco e apaga o arquivo privado correspondente."""
    evidence = get_object_or_404(
        EvidenceItem.objects.select_related("machine"),
        pk=evidence_id,
        machine__owner=request.user,
    )
    machine_slug = evidence.machine.slug

    try:
        file_path = resolve_private_evidence_path(evidence.machine_id, evidence.storage_filename)
        file_path.unlink(missing_ok=True)
    except ValidationError:
        pass

    evidence.delete()
    messages.success(request, "Evidencia removida.")
    return redirect("evidence:gallery", slug=machine_slug)
