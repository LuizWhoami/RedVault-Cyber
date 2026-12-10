"""Modelos da Knowledge Base de Pentest do RedVault."""

from django.conf import settings
from django.db import models
from django.utils.text import slugify


class PhaseCategory(models.Model):
    """Fase ou categoria principal da metodologia de pentest."""

    name = models.CharField(max_length=120, unique=True)
    slug = models.SlugField(max_length=140, unique=True)
    order = models.PositiveIntegerField(default=0)
    summary = models.TextField(blank=True)

    class Meta:
        ordering = ["order", "name"]
        verbose_name = "Fase / Categoria"
        verbose_name_plural = "Fases / Categorias"

    def save(self, *args, **kwargs):
        if not self.slug:
            self.slug = slugify(self.name)
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return self.name


class Technique(models.Model):
    """Tecnica ou topico de metodologia dentro de uma fase."""

    phase = models.ForeignKey(
        PhaseCategory,
        on_delete=models.CASCADE,
        related_name="techniques",
    )
    title = models.CharField(max_length=160)
    slug = models.SlugField(max_length=180, blank=True)
    summary = models.TextField()
    details = models.TextField(blank=True)
    tags = models.CharField(max_length=255, blank=True, help_text="Separadas por virgula")
    is_custom = models.BooleanField(default=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="custom_techniques",
    )
    studied_by = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        blank=True,
        related_name="studied_techniques",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["phase__order", "title"]
        verbose_name = "Tecnica"
        verbose_name_plural = "Tecnicas"

    def save(self, *args, **kwargs):
        if not self.slug:
            base = slugify(self.title) or "tecnica"
            self.slug = f"{base}-{self.pk or 'new'}"
        super().save(*args, **kwargs)

    def tag_list(self) -> list[str]:
        return [t.strip() for t in self.tags.split(",") if t.strip()]

    def __str__(self) -> str:
        return f"{self.title} ({self.phase.name})"


class Tool(models.Model):
    """Ferramenta ofensiva ou de apoio documentada na Knowledge Base."""

    phase = models.ForeignKey(
        PhaseCategory,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="tools",
    )
    name = models.CharField(max_length=120)
    slug = models.SlugField(max_length=140, unique=True)
    category_label = models.CharField(max_length=100, help_text="Ex: Enumeracao de Rede, Web Scanner")
    description = models.TextField()
    purpose = models.TextField(help_text="Finalidade principal da ferramenta")
    when_to_use = models.TextField(help_text="Quando utilizar durante o pentest")
    basic_syntax = models.CharField(max_length=255, blank=True)
    parameters_notes = models.TextField(blank=True, help_text="Explicacao de parametros importantes")
    usage_examples = models.TextField(blank=True, help_text="Exemplos praticos de utilizacao")
    notes = models.TextField(blank=True, help_text="Observacoes e limitacoes")
    official_references = models.TextField(blank=True, help_text="URLs ou referencias oficiais")
    tags = models.CharField(max_length=255, blank=True, help_text="Separadas por virgula")
    is_custom = models.BooleanField(default=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="custom_tools",
    )
    favorited_by = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        blank=True,
        related_name="favorite_tools",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]
        verbose_name = "Ferramenta"
        verbose_name_plural = "Ferramentas"

    def save(self, *args, **kwargs):
        if not self.slug:
            base = slugify(self.name) or "tool"
            candidate = base
            counter = 1
            while Tool.objects.filter(slug=candidate).exclude(pk=self.pk).exists():
                counter += 1
                candidate = f"{base}-{counter}"
            self.slug = candidate
        super().save(*args, **kwargs)

    def tag_list(self) -> list[str]:
        return [t.strip() for t in self.tags.split(",") if t.strip()]

    def __str__(self) -> str:
        return self.name


class CommandSnippet(models.Model):
    """Comando reutilizavel com suporte a variaveis como {IP}, {DOMAIN}, {PORT}, {URL}, {WORDLIST}."""

    LEVEL_CHOICES = [
        ("basic", "Basico"),
        ("advanced", "Avancado"),
    ]

    tool = models.ForeignKey(
        Tool,
        on_delete=models.CASCADE,
        related_name="commands",
    )
    phase = models.ForeignKey(
        PhaseCategory,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="commands",
    )
    title = models.CharField(max_length=160)
    level = models.CharField(max_length=20, choices=LEVEL_CHOICES, default="basic")
    command_template = models.TextField(
        help_text="Use variaveis como {IP}, {DOMAIN}, {PORT}, {URL}, {WORDLIST}"
    )
    explanation = models.TextField(blank=True)
    tags = models.CharField(max_length=255, blank=True)
    is_custom = models.BooleanField(default=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="custom_commands",
    )
    favorited_by = models.ManyToManyField(
        settings.AUTH_USER_MODEL,
        blank=True,
        related_name="favorite_commands",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["tool__name", "level", "title"]
        verbose_name = "Comando"
        verbose_name_plural = "Comandos"

    def save(self, *args, **kwargs):
        if not self.phase_id and self.tool and self.tool.phase_id:
            self.phase_id = self.tool.phase_id
        super().save(*args, **kwargs)

    def tag_list(self) -> list[str]:
        return [t.strip() for t in self.tags.split(",") if t.strip()]

    def __str__(self) -> str:
        return f"{self.tool.name}: {self.title}"
