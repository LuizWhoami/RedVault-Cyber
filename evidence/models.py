"""Modelos do Módulo de Evidências: screenshots, anexos, categorias e descobertas."""

import uuid
from django.db import models
from django.utils import timezone
from ctf.models import Machine
from workspace.models import WorkspaceStage


def generate_secure_storage_name(original_filename: str, extension: str) -> str:
    """Gera um nome interno seguro com UUID e extensao validada."""
    return f"{uuid.uuid4().hex}{extension.lower()}"


class EvidenceItem(models.Model):
    """Evidencia (screenshot ou anexo tecnico) vinculada a uma maquina do usuario."""

    CATEGORY_CHOICES = [
        ("recon", "Reconhecimento"),
        ("enum", "Enumeracao"),
        ("exploit", "Exploracao"),
        ("initial_access", "Acesso Inicial"),
        ("post_exploit", "Pos-exploracao"),
        ("privesc", "Privilege Escalation"),
        ("flags", "Flags"),
        ("general", "Geral"),
    ]

    machine = models.ForeignKey(
        Machine,
        on_delete=models.CASCADE,
        related_name="evidences",
    )
    stage = models.ForeignKey(
        WorkspaceStage,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="evidences",
    )
    category = models.CharField(
        max_length=24,
        choices=CATEGORY_CHOICES,
        default="general",
    )
    finding = models.CharField(
        max_length=200,
        blank=True,
        help_text="Descoberta ou achado associado (ex: Porta 445 SMB aberta, SUID em /usr/bin/find)",
    )
    description = models.TextField(
        help_text="Descricao tecnica da evidencia ou screenshot",
    )
    captured_at = models.DateTimeField(default=timezone.now)

    # Armazenamento interno seguro em PRIVATE_MEDIA_ROOT
    storage_filename = models.CharField(max_length=120, unique=True)
    mime_type = models.CharField(max_length=100, blank=True)
    file_size = models.PositiveIntegerField(default=0)
    is_image = models.BooleanField(default=False)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-captured_at", "-created_at"]
        verbose_name = "Evidencia"
        verbose_name_plural = "Evidencias"

    def __str__(self) -> str:
        return f"[{self.get_category_display()}] {self.finding or self.storage_filename}"
