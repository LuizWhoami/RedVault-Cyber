"""Views principais do RedVault: dashboard, busca global e healthcheck."""

from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import render
from django.utils import timezone


def healthcheck(request: HttpRequest) -> HttpResponse:
    """Endpoint simples para verificar que o servico Django esta respondendo."""
    return JsonResponse({"status": "ok", "service": "redvault", "stage": 3})


@login_required
def dashboard_view(request: HttpRequest) -> HttpResponse:
    """Exibe o dashboard principal focado em produtividade de estudos de pentest."""
    # Contadores iniciais (0 ate os modulos knowledge/ctf/workspace serem populados nas Etapas 4-6)
    metrics = {
        "total_ctfs": 0,
        "in_progress_machines": 0,
        "completed_machines": 0,
        "tools_count": 0,
        "techniques_count": 0,
        "study_progress_pct": 0,
    }

    recent_machines = []
    recent_activities = [
        {
            "timestamp": timezone.localtime(timezone.now()),
            "label": "Sessao autenticada iniciada no RedVault",
            "module": "AUTH",
        }
    ]

    context = {
        "page_title": "Dashboard",
        "breadcrumbs": [
            {"label": "RedVault", "url": "/"},
            {"label": "Dashboard", "url": None},
        ],
        "metrics": metrics,
        "recent_machines": recent_machines,
        "recent_activities": recent_activities,
        "active_nav": "dashboard",
    }
    return render(request, "core/dashboard.html", context)


@login_required
def global_search_view(request: HttpRequest) -> HttpResponse:
    """Busca global inicial por modulos, atalhos e termos."""
    query = request.GET.get("q", "").strip()

    shortcuts = [
        {
            "title": "Dashboard Operacional",
            "category": "Core",
            "description": "Visao geral de CTFs, maquinas em andamento e atividades recentes.",
            "url": "/",
        },
        {
            "title": "Sessoes Ativas e Seguranca",
            "category": "Accounts",
            "description": "Gerencie sessoes abertas, revogue acessos e altere sua senha.",
            "url": "/accounts/sessions/",
        },
        {
            "title": "Knowledge Base (Etapa 4)",
            "category": "Metodologias & Comandos",
            "description": "Fases de pentest, ferramentas, comandos com variaveis e favoritos.",
            "url": "/#modulo-knowledge",
        },
        {
            "title": "CTF Manager & Workspace (Etapas 5-6)",
            "category": "Laboratorios & Notas",
            "description": "Gerencie plataformas, maquinas, etapas do pentest e checklists.",
            "url": "/#modulo-ctf",
        },
    ]

    if query:
        q_lower = query.lower()
        results = [
            item
            for item in shortcuts
            if q_lower in item["title"].lower()
            or q_lower in item["category"].lower()
            or q_lower in item["description"].lower()
        ]
    else:
        results = shortcuts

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
