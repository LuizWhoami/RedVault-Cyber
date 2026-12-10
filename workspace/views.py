"""Views do Pentest Workspace com isolamento por usuário e integração com Knowledge Base."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import Q
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST
from ctf.models import Machine
from knowledge.models import CommandSnippet, Technique, Tool
from .forms import ChecklistItemForm, NewStageForm, StageContentForm
from .models import StageChecklistItem, WorkspaceStage


def _get_owned_machine_and_stage(
    user, slug: str, stage_id: int | None = None
) -> tuple[Machine, WorkspaceStage]:
    machine = get_object_or_404(
        Machine.objects.select_related("platform"),
        owner=user,
        slug=slug,
    )
    WorkspaceStage.ensure_default_stages(machine)
    stages = list(WorkspaceStage.objects.filter(machine=machine).order_by("order", "id"))

    if stage_id is not None:
        stage = get_object_or_404(WorkspaceStage, pk=stage_id, machine=machine)
    else:
        stage = stages[0]
    return machine, stage


def _compute_progress(stages) -> tuple[int, int, int]:
    total = len(stages)
    if total == 0:
        return 0, 0, 0
    done = sum(1 for s in stages if s.is_completed)
    pct = int((done / total) * 100)
    return pct, done, total


@login_required
def workspace_detail_view(
    request: HttpRequest, slug: str, stage_id: int | None = None
) -> HttpResponse:
    """Exibe o Pentest Workspace de uma máquina, com etapas, checklist e consulta à KB."""
    machine, active_stage = _get_owned_machine_and_stage(request.user, slug, stage_id)
    machine.last_accessed_at = timezone.now()
    machine.save(update_fields=["last_accessed_at"])

    stages = list(
        WorkspaceStage.objects.filter(machine=machine)
        .prefetch_related("checklist_items")
        .order_by("order", "id")
    )
    progress_pct, completed_count, total_count = _compute_progress(stages)

    show_methodology = request.GET.get("methodology") == "1"
    kb_query = request.GET.get("kb_q", "").strip()

    related_tools = []
    related_techniques = []
    related_commands = []

    if show_methodology:
        stage_words = [w for w in active_stage.title.replace("-", " ").split() if len(w) > 3]
        base_q = Q()
        for word in stage_words:
            base_q |= Q(name__icontains=word) | Q(description__icontains=word) | Q(tags__icontains=word)

        tools_qs = Tool.objects.select_related("phase").prefetch_related("commands")
        techs_qs = Technique.objects.select_related("phase")
        cmds_qs = CommandSnippet.objects.select_related("tool", "phase")

        if kb_query:
            tools_qs = tools_qs.filter(
                Q(name__icontains=kb_query)
                | Q(description__icontains=kb_query)
                | Q(tags__icontains=kb_query)
            )
            techs_qs = techs_qs.filter(
                Q(title__icontains=kb_query)
                | Q(summary__icontains=kb_query)
                | Q(tags__icontains=kb_query)
            )
            cmds_qs = cmds_qs.filter(
                Q(title__icontains=kb_query)
                | Q(command_template__icontains=kb_query)
                | Q(tags__icontains=kb_query)
                | Q(tool__name__icontains=kb_query)
            )
        elif base_q:
            matched_tools = tools_qs.filter(base_q)
            matched_techs = techs_qs.filter(
                Q(title__icontains=active_stage.title)
                | Q(phase__name__icontains=stage_words[0] if stage_words else "")
                | Q(summary__icontains=stage_words[0] if stage_words else "")
            )
            matched_cmds = cmds_qs.filter(
                Q(title__icontains=stage_words[0] if stage_words else "")
                | Q(command_template__icontains=stage_words[0] if stage_words else "")
                | Q(tool__in=matched_tools)
            ).distinct()
            tools_qs = matched_tools if matched_tools.exists() else tools_qs[:8]
            techs_qs = matched_techs if matched_techs.exists() else techs_qs[:8]
            cmds_qs = matched_cmds if matched_cmds.exists() else cmds_qs[:12]

        related_tools = tools_qs[:10]
        related_techniques = techs_qs[:10]
        related_commands = cmds_qs[:15]

    stage_form = StageContentForm(instance=active_stage)
    new_stage_form = NewStageForm()
    checklist_form = ChecklistItemForm()

    context = {
        "page_title": f"Workspace — {machine.name}",
        "breadcrumbs": [
            {"label": "RedVault", "url": "/"},
            {"label": "CTF Manager", "url": "/ctf/"},
            {"label": machine.name, "url": f"/ctf/machines/{machine.slug}/"},
            {"label": active_stage.title, "url": None},
        ],
        "active_nav": "ctf",
        "machine": machine,
        "stages": stages,
        "active_stage": active_stage,
        "stage_form": stage_form,
        "new_stage_form": new_stage_form,
        "checklist_form": checklist_form,
        "progress_pct": progress_pct,
        "completed_count": completed_count,
        "total_count": total_count,
        "show_methodology": show_methodology,
        "kb_query": kb_query,
        "related_tools": related_tools,
        "related_techniques": related_techniques,
        "related_commands": related_commands,
    }
    return render(request, "workspace/detail.html", context)


@require_POST
@login_required
def save_stage_view(request: HttpRequest, slug: str, stage_id: int) -> HttpResponse:
    """Salva anotações, blocos de código, conclusão, tags, observações e links da etapa."""
    machine, stage = _get_owned_machine_and_stage(request.user, slug, stage_id)
    form = StageContentForm(request.POST, instance=stage)
    if form.is_valid():
        form.save()
        machine.last_accessed_at = timezone.now()
        machine.save(update_fields=["last_accessed_at"])
        messages.success(request, f"Etapa '{stage.title}' salva com sucesso.")
    else:
        messages.error(request, "Verifique os campos da etapa antes de salvar.")
    return redirect("workspace:stage_detail", slug=machine.slug, stage_id=stage.id)


@require_POST
@login_required
def toggle_stage_completed_view(request: HttpRequest, slug: str, stage_id: int) -> HttpResponse:
    """Alterna o status de concluída da etapa e atualiza a barra de progresso."""
    machine, stage = _get_owned_machine_and_stage(request.user, slug, stage_id)
    stage.is_completed = not stage.is_completed
    stage.save()
    status_msg = "concluída" if stage.is_completed else "reaberta"
    messages.success(request, f"Etapa '{stage.title}' marcada como {status_msg}.")
    return redirect("workspace:stage_detail", slug=machine.slug, stage_id=stage.id)


@require_POST
@login_required
def add_stage_view(request: HttpRequest, slug: str) -> HttpResponse:
    """Adiciona uma nova etapa personalizada ao final do workspace da máquina."""
    machine, _ = _get_owned_machine_and_stage(request.user, slug)
    form = NewStageForm(request.POST)
    if form.is_valid():
        last_order = (
            WorkspaceStage.objects.filter(machine=machine)
            .order_by("-order")
            .values_list("order", flat=True)
            .first()
            or 0
        )
        new_stage = WorkspaceStage.objects.create(
            machine=machine,
            title=form.cleaned_data["title"].strip(),
            order=last_order + 1,
        )
        messages.success(request, f"Etapa '{new_stage.title}' adicionada.")
        return redirect("workspace:stage_detail", slug=machine.slug, stage_id=new_stage.id)
    messages.error(request, "Informe um nome válido para a nova etapa.")
    return redirect("workspace:home", slug=machine.slug)


@require_POST
@login_required
def delete_stage_view(request: HttpRequest, slug: str, stage_id: int) -> HttpResponse:
    """Remove uma etapa da máquina e reordena as etapas restantes."""
    machine, stage = _get_owned_machine_and_stage(request.user, slug, stage_id)
    title = stage.title
    with transaction.atomic():
        stage.delete()
        remaining = list(WorkspaceStage.objects.filter(machine=machine).order_by("order", "id"))
        for idx, item in enumerate(remaining, start=1):
            if item.order != idx:
                item.order = idx
                item.save(update_fields=["order"])
    messages.success(request, f"Etapa '{title}' removida.")
    return redirect("workspace:home", slug=machine.slug)


@require_POST
@login_required
def move_stage_view(request: HttpRequest, slug: str, stage_id: int, direction: str) -> HttpResponse:
    """Reorganiza a ordem de uma etapa para cima ('up') ou para baixo ('down')."""
    machine, stage = _get_owned_machine_and_stage(request.user, slug, stage_id)
    stages = list(WorkspaceStage.objects.filter(machine=machine).order_by("order", "id"))
    for idx, s in enumerate(stages):
        s.order = idx + 1

    idx = next((i for i, s in enumerate(stages) if s.pk == stage.pk), None)
    if idx is not None:
        target_idx = idx - 1 if direction == "up" else idx + 1
        if 0 <= target_idx < len(stages):
            stages[idx], stages[target_idx] = stages[target_idx], stages[idx]
            with transaction.atomic():
                for i, s in enumerate(stages, start=1):
                    s.order = i
                    s.save(update_fields=["order"])
            messages.success(request, f"Ordem da etapa '{stage.title}' atualizada.")

    return redirect("workspace:stage_detail", slug=machine.slug, stage_id=stage.id)


@require_POST
@login_required
def add_checklist_item_view(request: HttpRequest, slug: str, stage_id: int) -> HttpResponse:
    """Adiciona um item ao checklist da etapa."""
    machine, stage = _get_owned_machine_and_stage(request.user, slug, stage_id)
    form = ChecklistItemForm(request.POST)
    if form.is_valid():
        last_order = (
            StageChecklistItem.objects.filter(stage=stage)
            .order_by("-order")
            .values_list("order", flat=True)
            .first()
            or 0
        )
        StageChecklistItem.objects.create(
            stage=stage,
            label=form.cleaned_data["label"].strip(),
            order=last_order + 1,
        )
        messages.success(request, "Item adicionado ao checklist.")
    else:
        messages.error(request, "Informe a descrição do item.")
    return redirect("workspace:stage_detail", slug=machine.slug, stage_id=stage.id)


@require_POST
@login_required
def toggle_checklist_item_view(
    request: HttpRequest, slug: str, stage_id: int, item_id: int
) -> HttpResponse:
    """Marca ou desmarca um item do checklist."""
    machine, stage = _get_owned_machine_and_stage(request.user, slug, stage_id)
    item = get_object_or_404(StageChecklistItem, pk=item_id, stage=stage)
    item.is_checked = not item.is_checked
    item.save(update_fields=["is_checked"])
    return redirect("workspace:stage_detail", slug=machine.slug, stage_id=stage.id)


@require_POST
@login_required
def delete_checklist_item_view(
    request: HttpRequest, slug: str, stage_id: int, item_id: int
) -> HttpResponse:
    """Remove um item do checklist."""
    machine, stage = _get_owned_machine_and_stage(request.user, slug, stage_id)
    item = get_object_or_404(StageChecklistItem, pk=item_id, stage=stage)
    item.delete()
    messages.success(request, "Item removido do checklist.")
    return redirect("workspace:stage_detail", slug=machine.slug, stage_id=stage.id)


@require_POST
@login_required
def insert_kb_command_view(
    request: HttpRequest, slug: str, stage_id: int, command_id: int
) -> HttpResponse:
    """Insere um comando da Knowledge Base nos blocos de código/anotações sem duplicar a KB."""
    machine, stage = _get_owned_machine_and_stage(request.user, slug, stage_id)
    cmd = get_object_or_404(CommandSnippet.objects.select_related("tool"), pk=command_id)

    rendered_cmd = cmd.command_template
    if machine.target_host:
        rendered_cmd = rendered_cmd.replace("{IP}", machine.target_host).replace("{DOMAIN}", machine.target_host)

    entry = f"# {cmd.tool.name} — {cmd.title}\n{rendered_cmd}"
    if stage.code_blocks.strip():
        stage.code_blocks = f"{stage.code_blocks.rstrip()}\n\n{entry}"
    else:
        stage.code_blocks = entry
    stage.save(update_fields=["code_blocks", "updated_at"])

    messages.success(request, f"Comando '{cmd.title}' inserido na etapa '{stage.title}'.")
    return redirect("workspace:stage_detail", slug=machine.slug, stage_id=stage.id)
