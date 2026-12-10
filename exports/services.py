"""Serviços de exportação Markdown (.md) e pacote completo (.zip) por máquina."""

import io
import re
import zipfile
from django.core.exceptions import ValidationError
from django.utils import timezone
from ctf.models import Machine
from evidence.models import EvidenceItem
from evidence.storage import resolve_private_evidence_path
from workspace.models import WorkspaceStage


def sanitize_export_filename(name: str, fallback: str = "report") -> str:
    """Sanitiza nomes de arquivo para cabeçalhos HTTP e entradas internas de ZIP."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", (name or "").strip()).strip("._-")
    return cleaned or fallback


def build_machine_markdown_report(machine: Machine) -> tuple[str, list[tuple[EvidenceItem, str]]]:
    """Gera o conteúdo Markdown completo de uma máquina e mapeia os caminhos internos das evidências."""
    WorkspaceStage.ensure_default_stages(machine)
    stages = list(
        WorkspaceStage.objects.filter(machine=machine)
        .prefetch_related("checklist_items")
        .order_by("order", "id")
    )
    evidences = list(
        EvidenceItem.objects.filter(machine=machine)
        .select_related("stage")
        .order_by("captured_at", "id")
    )

    total_stages = len(stages)
    completed_stages = sum(1 for s in stages if s.is_completed)
    progress_pct = int((completed_stages / total_stages) * 100) if total_stages else 0
    generated_at = timezone.localtime(timezone.now()).strftime("%d/%m/%Y %H:%M")

    lines: list[str] = [
        f"# Relatório Técnico de Pentest — {machine.name}",
        "",
        f"- **Plataforma / Categoria:** {machine.platform.name}",
        f"- **Host / IP:** `{machine.target_host or 'Não definido'}`",
        f"- **Sistema Operacional:** {machine.get_operating_system_display()}",
        f"- **Dificuldade:** {machine.get_difficulty_display()}",
        f"- **Status:** {machine.get_status_display()}",
        f"- **Progresso do Workspace:** {completed_stages}/{total_stages} etapas ({progress_pct}%)",
        f"- **Data de Início:** {machine.started_at.strftime('%d/%m/%Y') if machine.started_at else '-'}",
        f"- **Data de Conclusão:** {machine.completed_at.strftime('%d/%m/%Y') if machine.completed_at else '-'}",
        f"- **Tags:** {machine.tags or '-'}",
        f"- **Exportado em:** {generated_at}",
        "",
    ]

    if machine.description.strip():
        lines.extend(
            [
                "## Resumo do Alvo",
                "",
                machine.description.strip(),
                "",
            ]
        )

    if machine.notes.strip():
        lines.extend(
            [
                "## Observações Gerais",
                "",
                machine.notes.strip(),
                "",
            ]
        )

    evidence_entries: list[tuple[EvidenceItem, str]] = []
    evidence_arc_by_id: dict[int, str] = {}
    for idx, ev in enumerate(evidences, start=1):
        safe_leaf = sanitize_export_filename(ev.storage_filename, fallback=f"evidence_{idx}")
        arc_path = f"evidences/{idx:02d}_{safe_leaf}"
        evidence_entries.append((ev, arc_path))
        evidence_arc_by_id[ev.id] = arc_path

    lines.extend(
        [
            "---",
            "",
            "## Etapas do Pentest Workspace",
            "",
        ]
    )

    for stage in stages:
        status_label = "Concluída" if stage.is_completed else "Em andamento / Pendente"
        lines.extend(
            [
                f"### {stage.order}. {stage.title} ({status_label})",
                "",
            ]
        )

        if stage.tags.strip():
            lines.append(f"**Tags:** `{stage.tags.strip()}`")
            lines.append("")

        if stage.markdown_notes.strip():
            lines.extend(
                [
                    "#### Anotações",
                    "",
                    stage.markdown_notes.strip(),
                    "",
                ]
            )

        if stage.code_blocks.strip():
            lines.extend(
                [
                    "#### Comandos e Saídas",
                    "",
                    "```bash",
                    stage.code_blocks.strip(),
                    "```",
                    "",
                ]
            )

        checklist = list(stage.checklist_items.all())
        if checklist:
            lines.append("#### Checklist")
            lines.append("")
            for item in checklist:
                mark = "x" if item.is_checked else " "
                lines.append(f"- [{mark}] {item.label}")
            lines.append("")

        if stage.observations.strip():
            lines.extend(
                [
                    "#### Observações da Etapa",
                    "",
                    stage.observations.strip(),
                    "",
                ]
            )

        links = stage.link_list()
        if links:
            lines.append("#### Links e Referências")
            lines.append("")
            for url in links:
                lines.append(f"- {url}")
            lines.append("")

        stage_evidences = [ev for ev in evidences if ev.stage_id == stage.id]
        if stage_evidences:
            lines.append("#### Evidências Vinculadas")
            lines.append("")
            for ev in stage_evidences:
                arc_path = evidence_arc_by_id[ev.id]
                title = ev.finding or ev.storage_filename
                lines.append(f"- **[{ev.get_category_display()}] {title}:** {ev.description} (`{arc_path}`)")
                if ev.is_image:
                    lines.append(f"  ![{title}]({arc_path})")
            lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## Índice Geral de Evidências",
            "",
        ]
    )

    if evidence_entries:
        for idx, (ev, arc_path) in enumerate(evidence_entries, start=1):
            captured = timezone.localtime(ev.captured_at).strftime("%d/%m/%Y %H:%M")
            stage_label = f"{ev.stage.order}. {ev.stage.title}" if ev.stage else "Sem etapa vinculada"
            title = ev.finding or ev.storage_filename
            lines.extend(
                [
                    f"### Evidência {idx:02d} — {title}",
                    f"- **Categoria:** {ev.get_category_display()}",
                    f"- **Etapa:** {stage_label}",
                    f"- **Data de Captura:** {captured}",
                    f"- **Arquivo no Pacote:** `{arc_path}` ({ev.mime_type}, {ev.file_size} bytes)",
                    f"- **Descrição:** {ev.description}",
                    "",
                ]
            )
            if ev.is_image:
                lines.append(f"![{title}]({arc_path})")
                lines.append("")
    else:
        lines.append("Nenhuma evidência registrada para esta máquina.")
        lines.append("")

    return "\n".join(lines), evidence_entries


def build_machine_zip_archive(machine: Machine) -> bytes:
    """Empacota o relatório Markdown e todas as evidências privadas em um arquivo ZIP seguro."""
    markdown_text, evidence_entries = build_machine_markdown_report(machine)
    safe_slug = sanitize_export_filename(machine.slug, fallback="machine")
    md_arcname = f"report_{safe_slug}.md"

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(md_arcname, markdown_text.encode("utf-8"))

        for ev, arc_path in evidence_entries:
            if not arc_path.startswith("evidences/") or ".." in arc_path:
                continue
            try:
                file_path = resolve_private_evidence_path(machine.id, ev.storage_filename)
            except ValidationError:
                continue
            if file_path.exists() and file_path.is_file():
                zf.write(file_path, arcname=arc_path)

    return buffer.getvalue()
