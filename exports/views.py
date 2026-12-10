"""Views de exportação Markdown (.md) e pacote ZIP (.zip) com verificação de propriedade."""

from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404
from ctf.models import Machine
from .services import (
    build_machine_markdown_report,
    build_machine_zip_archive,
    sanitize_export_filename,
)


@login_required
def export_machine_markdown_view(request: HttpRequest, slug: str) -> HttpResponse:
    """Exporta o relatório técnico da máquina do usuário em formato Markdown (.md)."""
    machine = get_object_or_404(
        Machine.objects.select_related("platform"),
        owner=request.user,
        slug=slug,
    )
    markdown_text, _ = build_machine_markdown_report(machine)
    safe_slug = sanitize_export_filename(machine.slug, fallback="machine")

    response = HttpResponse(markdown_text, content_type="text/markdown; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="report_{safe_slug}.md"'
    response["X-Content-Type-Options"] = "nosniff"
    return response


@login_required
def export_machine_zip_view(request: HttpRequest, slug: str) -> HttpResponse:
    """Exporta o pacote ZIP contendo o relatório Markdown e as evidências privadas da máquina."""
    machine = get_object_or_404(
        Machine.objects.select_related("platform"),
        owner=request.user,
        slug=slug,
    )
    zip_bytes = build_machine_zip_archive(machine)
    safe_slug = sanitize_export_filename(machine.slug, fallback="machine")

    response = HttpResponse(zip_bytes, content_type="application/zip")
    response["Content-Disposition"] = f'attachment; filename="redvault_{safe_slug}.zip"'
    response["X-Content-Type-Options"] = "nosniff"
    return response
