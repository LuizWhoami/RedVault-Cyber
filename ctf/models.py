"""Modelos do CTF Manager: plataformas/categorias e maquinas com isolamento por usuario."""

from django.conf import settings
from django.db import models
from django.utils import timezone
from django.utils.text import slugify


DEFAULT_PLATFORMS = [
    ("TryHackMe", "Rooms, learning paths e desafios praticos do TryHackMe."),
    ("Hack The Box", "Maquinas ativas, aposentadas e Sherlock/Pro Labs do HTB."),
    ("CTFs privados", "Competicoes fechadas, eventos corporativos ou desafios privados."),
    ("Laboratorios proprios", "VMs locais, VulnHub, Docker labs e ambientes internos."),
    ("Outros", "Outras plataformas e ambientes de treinamento ofensivo."),
]


class PlatformCategory(models.Model):
    """Plataforma ou categoria de CTF pertencente a um usuario."""

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="ctf_platforms",
    )
    name = models.CharField(max_length=120)
    slug = models.SlugField(max_length=140)
    description = models.CharField(max_length=255, blank=True)
    is_default = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]
        unique_together = [("owner", "slug")]
        verbose_name = "Plataforma / Categoria"
        verbose_name_plural = "Plataformas / Categorias"

    def save(self, *args, **kwargs):
        if not self.slug:
            base = slugify(self.name) or "plataforma"
            candidate = base
            counter = 1
            while PlatformCategory.objects.filter(owner=self.owner, slug=candidate).exclude(pk=self.pk).exists():
                counter += 1
                candidate = f"{base}-{counter}"
            self.slug = candidate
        super().save(*args, **kwargs)

    @classmethod
    def ensure_defaults_for_user(cls, user) -> None:
        for name, description in DEFAULT_PLATFORMS:
            slug = slugify(name)
            cls.objects.get_or_create(
                owner=user,
                slug=slug,
                defaults={
                    "name": name,
                    "description": description,
                    "is_default": True,
                },
            )

    def __str__(self) -> str:
        return self.name


class Machine(models.Model):
    """Maquina, alvo ou desafio de CTF isolado por usuario."""

    OS_CHOICES = [
        ("linux", "Linux"),
        ("windows", "Windows"),
        ("ad", "Active Directory"),
        ("web", "Web / API"),
        ("other", "Outro"),
    ]

    DIFFICULTY_CHOICES = [
        ("easy", "Facil"),
        ("medium", "Medio"),
        ("hard", "Dificil"),
        ("insane", "Insano"),
    ]

    STATUS_CHOICES = [
        ("not_started", "Nao iniciado"),
        ("in_progress", "Em andamento"),
        ("completed", "Concluido"),
        ("archived", "Arquivado"),
    ]

    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="ctf_machines",
    )
    platform = models.ForeignKey(
        PlatformCategory,
        on_delete=models.PROTECT,
        related_name="machines",
    )
    name = models.CharField(max_length=140)
    slug = models.SlugField(max_length=160)
    target_host = models.CharField(
        max_length=255,
        blank=True,
        help_text="Endereco IP ou hostname do alvo (ex: 10.10.10.45 ou alvo.htb)",
    )
    operating_system = models.CharField(max_length=20, choices=OS_CHOICES, default="linux")
    difficulty = models.CharField(max_length=20, choices=DIFFICULTY_CHOICES, default="easy")
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="not_started")
    started_at = models.DateField(null=True, blank=True)
    completed_at = models.DateField(null=True, blank=True)
    description = models.TextField(blank=True)
    tags = models.CharField(max_length=255, blank=True, help_text="Separadas por virgula")
    notes = models.TextField(blank=True)
    last_accessed_at = models.DateTimeField(default=timezone.now)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-last_accessed_at", "-created_at"]
        unique_together = [("owner", "slug")]
        verbose_name = "Maquina / CTF"
        verbose_name_plural = "Maquinas / CTFs"

    def save(self, *args, **kwargs):
        if not self.slug:
            base = slugify(self.name) or "machine"
            candidate = base
            counter = 1
            while Machine.objects.filter(owner=self.owner, slug=candidate).exclude(pk=self.pk).exists():
                counter += 1
                candidate = f"{base}-{counter}"
            self.slug = candidate
        super().save(*args, **kwargs)

    def tag_list(self) -> list[str]:
        return [t.strip() for t in self.tags.split(",") if t.strip()]

    def __str__(self) -> str:
        return f"{self.name} ({self.platform.name})"
