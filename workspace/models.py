"""Modelos do Pentest Workspace: etapas, anotações, checklists e comandos por máquina."""

from django.db import models
from django.utils import timezone
from ctf.models import Machine


DEFAULT_WORKSPACE_STAGES = [
    "Reconhecimento",
    "Enumeração",
    "Exploração",
    "Acesso inicial",
    "Pós-exploração",
    "Privilege Escalation",
    "Flags",
    "Evidências",
    "Conclusão",
]


class WorkspaceStage(models.Model):
    """Etapa de documentação de pentest associada a uma máquina específica."""

    machine = models.ForeignKey(
        Machine,
        on_delete=models.CASCADE,
        related_name="workspace_stages",
    )
    title = models.CharField(max_length=140)
    order = models.PositiveIntegerField(default=1)
    is_completed = models.BooleanField(default=False)
    completed_at = models.DateTimeField(null=True, blank=True)

    # Conteúdo e documentação da etapa
    markdown_notes = models.TextField(blank=True)
    code_blocks = models.TextField(
        blank=True,
        help_text="Comandos executados, trechos de código ou saídas relevantes",
    )
    tags = models.CharField(max_length=255, blank=True, help_text="Separadas por vírgula")
    observations = models.TextField(blank=True)
    links = models.TextField(
        blank=True,
        help_text="Um link ou referência por linha",
    )

    updated_at = models.DateTimeField(auto_now=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["order", "id"]
        verbose_name = "Etapa do Workspace"
        verbose_name_plural = "Etapas do Workspace"

    def save(self, *args, **kwargs):
        if self.is_completed and not self.completed_at:
            self.completed_at = timezone.now()
        elif not self.is_completed:
            self.completed_at = None
        super().save(*args, **kwargs)

    def tag_list(self) -> list[str]:
        return [t.strip() for t in self.tags.split(",") if t.strip()]

    def link_list(self) -> list[str]:
        return [line.strip() for line in self.links.splitlines() if line.strip()]

    @classmethod
    def ensure_default_stages(cls, machine: Machine) -> None:
        if cls.objects.filter(machine=machine).exists():
            return
        for idx, stage_title in enumerate(DEFAULT_WORKSPACE_STAGES, start=1):
            cls.objects.create(
                machine=machine,
                title=stage_title,
                order=idx,
            )

    def __str__(self) -> str:
        return f"{self.order}. {self.title} [{self.machine.name}]"


class StageChecklistItem(models.Model):
    """Item de checklist dentro de uma etapa do Pentest Workspace."""

    stage = models.ForeignKey(
        WorkspaceStage,
        on_delete=models.CASCADE,
        related_name="checklist_items",
    )
    label = models.CharField(max_length=240)
    is_checked = models.BooleanField(default=False)
    order = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["order", "id"]
        verbose_name = "Item de Checklist"
        verbose_name_plural = "Itens de Checklist"

    def __str__(self) -> str:
        mark = "x" if self.is_checked else " "
        return f"[{mark}] {self.label}"
