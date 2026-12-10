"""Views da Knowledge Base: metodologias, ferramentas, comandos e favoritos."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.text import slugify
from django.views.decorators.http import require_POST
from .forms import CustomCommandForm, CustomTechniqueForm, CustomToolForm
from .models import CommandSnippet, PhaseCategory, Technique, Tool


def _unique_slug(model_cls, base_text: str) -> str:
    base = slugify(base_text) or "item"
    candidate = base
    counter = 2
    while model_cls.objects.filter(slug=candidate).exists():
        candidate = f"{base}-{counter}"
        counter += 1
    return candidate


@login_required
def knowledge_home_view(request: HttpRequest) -> HttpResponse:
    """Exibe fases, ferramentas, tecnicas e banco de comandos com filtros e favoritos."""
    phases = PhaseCategory.objects.all()
    phase_slug = request.GET.get("phase", "").strip()
    query = request.GET.get("q", "").strip()
    only_favorites = request.GET.get("favorites", "").strip() in {"1", "true", "yes"}

    selected_phase = None
    tools_qs = Tool.objects.select_related("phase").prefetch_related("commands")
    techniques_qs = Technique.objects.select_related("phase")
    commands_qs = CommandSnippet.objects.select_related("tool", "phase")

    if phase_slug:
        selected_phase = PhaseCategory.objects.filter(slug=phase_slug).first()
        if selected_phase:
            tools_qs = tools_qs.filter(Q(phase=selected_phase) | Q(commands__phase=selected_phase)).distinct()
            techniques_qs = techniques_qs.filter(phase=selected_phase)
            commands_qs = commands_qs.filter(Q(phase=selected_phase) | Q(tool__phase=selected_phase)).distinct()

    if query:
        tools_qs = tools_qs.filter(
            Q(name__icontains=query)
            | Q(description__icontains=query)
            | Q(purpose__icontains=query)
            | Q(tags__icontains=query)
        )
        techniques_qs = techniques_qs.filter(
            Q(title__icontains=query)
            | Q(summary__icontains=query)
            | Q(details__icontains=query)
            | Q(tags__icontains=query)
        )
        commands_qs = commands_qs.filter(
            Q(title__icontains=query)
            | Q(command_template__icontains=query)
            | Q(explanation__icontains=query)
            | Q(tags__icontains=query)
            | Q(tool__name__icontains=query)
        )

    fav_tool_ids = set(request.user.favorite_tools.values_list("id", flat=True))
    fav_cmd_ids = set(request.user.favorite_commands.values_list("id", flat=True))
    studied_ids = set(request.user.studied_techniques.values_list("id", flat=True))

    if only_favorites:
        tools_qs = tools_qs.filter(id__in=fav_tool_ids)
        commands_qs = commands_qs.filter(id__in=fav_cmd_ids)

    context = {
        "page_title": "Knowledge Base",
        "breadcrumbs": [
            {"label": "RedVault", "url": "/"},
            {"label": "Knowledge Base", "url": None},
        ],
        "active_nav": "knowledge",
        "phases": phases,
        "selected_phase": selected_phase,
        "tools": tools_qs,
        "techniques": techniques_qs,
        "commands": commands_qs,
        "query": query,
        "only_favorites": only_favorites,
        "fav_tool_ids": fav_tool_ids,
        "fav_cmd_ids": fav_cmd_ids,
        "studied_ids": studied_ids,
        "tool_form": CustomToolForm(),
        "command_form": CustomCommandForm(),
        "technique_form": CustomTechniqueForm(),
    }
    return render(request, "knowledge/index.html", context)


@login_required
def tool_detail_view(request: HttpRequest, slug: str) -> HttpResponse:
    """Exibe detalhes completos de uma ferramenta e seus comandos."""
    tool = get_object_or_404(
        Tool.objects.select_related("phase").prefetch_related("commands"),
        slug=slug,
    )
    is_favorite = request.user.favorite_tools.filter(pk=tool.pk).exists()
    context = {
        "page_title": tool.name,
        "breadcrumbs": [
            {"label": "RedVault", "url": "/"},
            {"label": "Knowledge Base", "url": "/knowledge/"},
            {"label": tool.name, "url": None},
        ],
        "active_nav": "knowledge",
        "tool": tool,
        "is_favorite": is_favorite,
    }
    return render(request, "knowledge/tool_detail.html", context)


@require_POST
@login_required
def toggle_favorite_tool_view(request: HttpRequest, tool_id: int) -> HttpResponse:
    tool = get_object_or_404(Tool, pk=tool_id)
    if request.user.favorite_tools.filter(pk=tool.pk).exists():
        request.user.favorite_tools.remove(tool)
        messages.success(request, f"'{tool.name}' removida dos favoritos.")
    else:
        request.user.favorite_tools.add(tool)
        messages.success(request, f"'{tool.name}' adicionada aos favoritos.")
    return redirect(request.META.get("HTTP_REFERER") or "knowledge:home")


@require_POST
@login_required
def toggle_favorite_command_view(request: HttpRequest, command_id: int) -> HttpResponse:
    cmd = get_object_or_404(CommandSnippet, pk=command_id)
    if request.user.favorite_commands.filter(pk=cmd.pk).exists():
        request.user.favorite_commands.remove(cmd)
        messages.success(request, f"Comando '{cmd.title}' removido dos favoritos.")
    else:
        request.user.favorite_commands.add(cmd)
        messages.success(request, f"Comando '{cmd.title}' adicionado aos favoritos.")
    return redirect(request.META.get("HTTP_REFERER") or "knowledge:home")


@require_POST
@login_required
def toggle_studied_technique_view(request: HttpRequest, technique_id: int) -> HttpResponse:
    tech = get_object_or_404(Technique, pk=technique_id)
    if request.user.studied_techniques.filter(pk=tech.pk).exists():
        request.user.studied_techniques.remove(tech)
        messages.success(request, f"Tecnica '{tech.title}' desmarcada como estudada.")
    else:
        request.user.studied_techniques.add(tech)
        messages.success(request, f"Tecnica '{tech.title}' marcada como estudada.")
    return redirect(request.META.get("HTTP_REFERER") or "knowledge:home")


@require_POST
@login_required
def create_custom_tool_view(request: HttpRequest) -> HttpResponse:
    form = CustomToolForm(request.POST)
    if form.is_valid():
        tool = form.save(commit=False)
        tool.slug = _unique_slug(Tool, tool.name)
        tool.is_custom = True
        tool.created_by = request.user
        tool.save()
        messages.success(request, f"Ferramenta personalizada '{tool.name}' cadastrada.")
    else:
        messages.error(request, "Verifique os campos da ferramenta personalizada.")
    return redirect("knowledge:home")


@require_POST
@login_required
def delete_custom_tool_view(request: HttpRequest, tool_id: int) -> HttpResponse:
    tool = get_object_or_404(Tool, pk=tool_id, is_custom=True, created_by=request.user)
    name = tool.name
    tool.delete()
    messages.success(request, f"Ferramenta '{name}' excluida.")
    return redirect("knowledge:home")


@require_POST
@login_required
def create_custom_command_view(request: HttpRequest) -> HttpResponse:
    form = CustomCommandForm(request.POST)
    if form.is_valid():
        cmd = form.save(commit=False)
        if not cmd.phase_id and cmd.tool.phase_id:
            cmd.phase = cmd.tool.phase
        cmd.is_custom = True
        cmd.created_by = request.user
        cmd.save()
        messages.success(request, f"Comando '{cmd.title}' cadastrado.")
    else:
        messages.error(request, "Verifique os campos do comando personalizado.")
    return redirect("knowledge:home")


@require_POST
@login_required
def delete_custom_command_view(request: HttpRequest, command_id: int) -> HttpResponse:
    cmd = get_object_or_404(CommandSnippet, pk=command_id, is_custom=True, created_by=request.user)
    title = cmd.title
    cmd.delete()
    messages.success(request, f"Comando '{title}' excluido.")
    return redirect("knowledge:home")


@require_POST
@login_required
def create_custom_technique_view(request: HttpRequest) -> HttpResponse:
    form = CustomTechniqueForm(request.POST)
    if form.is_valid():
        tech = form.save(commit=False)
        tech.is_custom = True
        tech.created_by = request.user
        tech.save()
        messages.success(request, f"Tecnica '{tech.title}' cadastrada.")
    else:
        messages.error(request, "Verifique os campos da tecnica personalizada.")
    return redirect("knowledge:home")


@require_POST
@login_required
def delete_custom_technique_view(request: HttpRequest, technique_id: int) -> HttpResponse:
    tech = get_object_or_404(Technique, pk=technique_id, is_custom=True, created_by=request.user)
    title = tech.title
    tech.delete()
    messages.success(request, f"Tecnica '{title}' excluida.")
    return redirect("knowledge:home")
