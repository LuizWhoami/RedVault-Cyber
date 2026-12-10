"""Views do CTF Manager: plataformas, maquinas, filtros, status rapido e exclusao."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.text import slugify
from django.views.decorators.http import require_POST
from .forms import MachineForm, PlatformForm
from .models import Machine, PlatformCategory


def _unique_slug(model_cls, owner, base_text: str) -> str:
    base = slugify(base_text) or "item"
    candidate = base
    counter = 2
    while model_cls.objects.filter(owner=owner, slug=candidate).exists():
        candidate = f"{base}-{counter}"
        counter += 1
    return candidate


@login_required
def ctf_home_view(request: HttpRequest) -> HttpResponse:
    """Exibe plataformas, filtros, listagem de maquinas e formularios de cadastro."""
    PlatformCategory.ensure_defaults_for_user(request.user)

    platforms = list(PlatformCategory.objects.filter(owner=request.user))
    user_machines = Machine.objects.filter(owner=request.user).select_related("platform")

    platform_slug = request.GET.get("platform", "").strip()
    query = request.GET.get("q", "").strip()
    status_filter = request.GET.get("status", "").strip()
    difficulty_filter = request.GET.get("difficulty", "").strip()

    selected_platform = None
    machines_qs = user_machines

    if platform_slug:
        selected_platform = PlatformCategory.objects.filter(
            owner=request.user, slug=platform_slug
        ).first()
        if selected_platform:
            machines_qs = machines_qs.filter(platform=selected_platform)

    if query:
        from django.db.models import Q

        machines_qs = machines_qs.filter(
            Q(name__icontains=query)
            | Q(target_host__icontains=query)
            | Q(description__icontains=query)
            | Q(tags__icontains=query)
        )

    if status_filter:
        machines_qs = machines_qs.filter(status=status_filter)

    if difficulty_filter:
        machines_qs = machines_qs.filter(difficulty=difficulty_filter)

    # Contagem por plataforma sem mutar instancias de modelo de forma ambigua
    counts_by_platform = {}
    for m in user_machines:
        counts_by_platform[m.platform_id] = counts_by_platform.get(m.platform_id, 0) + 1

    platform_items = [
        {
            "id": p.id,
            "name": p.name,
            "slug": p.slug,
            "is_default": p.is_default,
            "machine_count": counts_by_platform.get(p.id, 0),
        }
        for p in platforms
    ]

    machine_form = MachineForm(request.user)
    platform_form = PlatformForm()

    context = {
        "page_title": "CTF Manager",
        "breadcrumbs": [
            {"label": "RedVault", "url": "/"},
            {"label": "CTF Manager", "url": None},
        ],
        "active_nav": "ctf",
        "platforms": platform_items,
        "selected_platform": selected_platform,
        "machines": machines_qs,
        "query": query,
        "status_filter": status_filter,
        "difficulty_filter": difficulty_filter,
        "status_choices": Machine.STATUS_CHOICES,
        "difficulty_choices": Machine.DIFFICULTY_CHOICES,
        "machine_form": machine_form,
        "platform_form": platform_form,
    }
    return render(request, "ctf/index.html", context)


@require_POST
@login_required
def create_platform_view(request: HttpRequest) -> HttpResponse:
    """Cria uma nova plataforma ou categoria personalizada para o usuario."""
    form = PlatformForm(request.POST)
    if form.is_valid():
        name = form.cleaned_data["name"].strip()
        slug = _unique_slug(PlatformCategory, request.user, name)
        PlatformCategory.objects.create(
            owner=request.user,
            name=name,
            slug=slug,
            description=form.cleaned_data.get("description", "").strip(),
            is_default=False,
        )
        messages.success(request, f"Plataforma '{name}' criada com sucesso.")
    else:
        messages.error(request, "Verifique os dados da plataforma.")
    return redirect("ctf:home")


@require_POST
@login_required
def delete_platform_view(request: HttpRequest, platform_id: int) -> HttpResponse:
    """Remove uma plataforma personalizada do usuario (se nao tiver maquinas vinculadas)."""
    platform = get_object_or_404(PlatformCategory, pk=platform_id, owner=request.user)
    if platform.is_default:
        messages.error(request, "Categorias padrao nao podem ser excluidas.")
        return redirect("ctf:home")
    if platform.machines.exists():
        messages.error(request, "Remova ou mova as maquinas desta plataforma antes de exclui-la.")
        return redirect("ctf:home")

    name = platform.name
    platform.delete()
    messages.success(request, f"Plataforma '{name}' removida.")
    return redirect("ctf:home")


@require_POST
@login_required
def create_machine_view(request: HttpRequest) -> HttpResponse:
    """Cadastra uma nova maquina/CTF pertencente ao usuario autenticado."""
    PlatformCategory.ensure_defaults_for_user(request.user)
    form = MachineForm(request.user, request.POST)
    if form.is_valid():
        machine = form.save(commit=False)
        machine.owner = request.user
        machine.slug = _unique_slug(Machine, request.user, machine.name)
        machine.last_accessed_at = timezone.now()
        machine.save()
        messages.success(request, f"Maquina '{machine.name}' cadastrada com sucesso.")
    else:
        messages.error(request, "Verifique os campos obrigatorios da maquina.")
    return redirect("ctf:home")


@login_required
def machine_detail_view(request: HttpRequest, slug: str) -> HttpResponse:
    """Exibe e edita os detalhes de uma maquina pertencente ao usuario."""
    machine = get_object_or_404(
        Machine.objects.select_related("platform"),
        owner=request.user,
        slug=slug,
    )
    machine.last_accessed_at = timezone.now()
    machine.save(update_fields=["last_accessed_at"])

    if request.method == "POST":
        form = MachineForm(request.user, request.POST, instance=machine)
        if form.is_valid():
            updated = form.save(commit=False)
            updated.last_accessed_at = timezone.now()
            updated.save()
            messages.success(request, f"Maquina '{updated.name}' atualizada.")
            return redirect("ctf:machine_detail", slug=updated.slug)
        messages.error(request, "Verifique os campos alterados.")
    else:
        form = MachineForm(request.user, instance=machine)

    context = {
        "page_title": machine.name,
        "breadcrumbs": [
            {"label": "RedVault", "url": "/"},
            {"label": "CTF Manager", "url": "/ctf/"},
            {"label": machine.name, "url": None},
        ],
        "active_nav": "ctf",
        "machine": machine,
        "form": form,
    }
    return render(request, "ctf/machine_detail.html", context)


@require_POST
@login_required
def delete_machine_view(request: HttpRequest, slug: str) -> HttpResponse:
    """Exclui uma maquina/CTF do usuario autenticado."""
    machine = get_object_or_404(Machine, owner=request.user, slug=slug)
    name = machine.name
    machine.delete()
    messages.success(request, f"Maquina '{name}' excluida.")
    return redirect("ctf:home")


@require_POST
@login_required
def quick_status_view(request: HttpRequest, slug: str) -> HttpResponse:
    """Atualiza rapidamente o status de uma maquina diretamente pela listagem."""
    machine = get_object_or_404(Machine, owner=request.user, slug=slug)
    new_status = request.POST.get("status", "").strip()
    valid_statuses = {code for code, _ in Machine.STATUS_CHOICES}
    if new_status in valid_statuses:
        machine.status = new_status
        if new_status == "completed" and not machine.completed_at:
            machine.completed_at = timezone.localdate()
        machine.last_accessed_at = timezone.now()
        machine.save(update_fields=["status", "completed_at", "last_accessed_at"])
        messages.success(request, f"Status de '{machine.name}' atualizado para {machine.get_status_display()}.")
    else:
        messages.error(request, "Status invalido.")
    return redirect("ctf:home")
