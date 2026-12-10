"""Views principais do RedVault: dashboard, busca global e healthcheck."""

from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import render
from django.utils import timezone
from ctf.models import Machine
from knowledge.models import CommandSnippet, Technique, Tool


def healthcheck(request: HttpRequest) -> HttpResponse:
    """Endpoint simples para verificar que o servico Django esta respondendo."""
    return JsonResponse({"status": "ok", "service": "redvault", "stage": 7})


@login_required
def dashboard_view(request: HttpRequest) -> HttpResponse:
    """Exibe o dashboard principal focado em produtividade de estudos de pentest."""
    user_machines = Machine.objects.filter(owner=request.user).select_related("platform")
    total_ctfs = user_machines.count()
    in_progress_machines = user_machines.filter(status="in_progress").count()
    completed_machines = user_machines.filter(status="completed").count()

    tools_count = Tool.objects.count()
    studied_count = request.user.studied_techniques.count()
    total_techniques = Technique.objects.count()
    progress_pct = int((studied_count / total_techniques) * 100) if total_techniques else 0

    recent_machines = list(user_machines[:5])
    active_target = (
        user_machines.filter(status="in_progress").first()
        or (recent_machines[0] if recent_machines else None)
    )

    recent_activities = [
        {
            "timestamp": timezone.localtime(m.last_accessed_at),
            "label": f"target={m.name} host={m.target_host or 'n/a'} status={m.status}",
            "module": m.platform.name.upper()[:6],
        }
        for m in recent_machines
    ]
    if not recent_activities:
        recent_activities = [
            {
                "timestamp": timezone.localtime(timezone.now()),
                "label": f"kb_tools={tools_count} studied_techniques={studied_count}",
                "module": "SYS",
            }
        ]

    context = {
        "page_title": "Dashboard",
        "breadcrumbs": [
            {"label": "RedVault", "url": "/"},
            {"label": "Dashboard", "url": None},
        ],
        "metrics": {
            "total_ctfs": total_ctfs,
            "in_progress_machines": in_progress_machines,
            "completed_machines": completed_machines,
            "tools_count": tools_count,
            "techniques_count": studied_count,
            "study_progress_pct": progress_pct,
        },
        "active_target": active_target,
        "recent_machines": recent_machines,
        "recent_activities": recent_activities,
        "active_nav": "dashboard",
    }
    return render(request, "core/dashboard.html", context)


@login_required
def global_search_view(request: HttpRequest) -> HttpResponse:
    """Busca global por maquinas, ferramentas, tecnicas e comandos."""
    query = request.GET.get("q", "").strip()

    results = []
    if query:
        for machine in Machine.objects.filter(owner=request.user).select_related("platform").filter(
            Q(name__icontains=query)
            | Q(target_host__icontains=query)
            | Q(description__icontains=query)
            | Q(tags__icontains=query)
        )[:15]:
            results.append(
                {
                    "title": machine.name,
                    "category": f"CTF • {machine.platform.name}",
                    "description": f"{machine.target_host or 'Sem host'} — {machine.get_status_display()}",
                    "url": f"/ctf/machines/{machine.slug}/",
                }
            )

        for tool in Tool.objects.filter(
            Q(name__icontains=query) | Q(description__icontains=query) | Q(tags__icontains=query)
        )[:15]:
            results.append(
                {
                    "title": tool.name,
                    "category": f"Ferramenta • {tool.category_label}",
                    "description": tool.purpose,
                    "url": f"/knowledge/tools/{tool.slug}/",
                }
            )

        for tech in Technique.objects.select_related("phase").filter(
            Q(title__icontains=query) | Q(summary__icontains=query) | Q(tags__icontains=query)
        )[:15]:
            results.append(
                {
                    "title": tech.title,
                    "category": f"Tecnica • {tech.phase.name}",
                    "description": tech.summary,
                    "url": f"/knowledge/?phase={tech.phase.slug}&q={query}",
                }
            )

        for cmd in CommandSnippet.objects.select_related("tool").filter(
            Q(title__icontains=query) | Q(command_template__icontains=query) | Q(tags__icontains=query)
        )[:15]:
            results.append(
                {
                    "title": f"{cmd.tool.name}: {cmd.title}",
                    "category": "Comando",
                    "description": cmd.command_template,
                    "url": f"/knowledge/tools/{cmd.tool.slug}/",
                }
            )
    else:
        results = [
            {
                "title": "CTF Manager",
                "category": "Plataformas & Maquinas",
                "description": "Organize TryHackMe, Hack The Box, CTFs privados e laboratorios proprios.",
                "url": "/ctf/",
            },
            {
                "title": "Knowledge Base",
                "category": "Metodologias & Comandos",
                "description": "Fases de pentest, ferramentas, comandos com variaveis e favoritos.",
                "url": "/knowledge/",
            },
            {
                "title": "Sessoes Ativas e Seguranca",
                "category": "Accounts",
                "description": "Gerencie sessoes abertas, revogue acessos e altere sua senha.",
                "url": "/accounts/sessions/",
            },
        ]

    context = {
        "page_title": "Busca Global",
        "breadcrumbs": [
            {"label": "RedVault", "url": "/"},
            {"label": "Busca", "url": None},
        ],
        "query": query,
        "results": results,
        "active_nav": "search",
    }
    return render(request, "core/search.html", context)
