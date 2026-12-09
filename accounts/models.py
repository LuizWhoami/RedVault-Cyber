"""Modelos de auditoria de autenticacao e controle de sessoes."""

from django.conf import settings
from django.db import models
from django.utils import timezone


class LoginAttemptLog(models.Model):
    """Registra tentativas de login para auditoria e analise de brute force."""

    username_attempt = models.CharField(max_length=150)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True)
    success = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name = "Tentativa de Login"
        verbose_name_plural = "Tentativas de Login"

    def __str__(self) -> str:
        status = "OK" if self.success else "FALHA"
        return f"[{status}] {self.username_attempt} ({self.ip_address or 'sem-ip'})"


class UserSessionRecord(models.Model):
    """Rastreia sessoes ativas do usuario para permitir logout por sessao."""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="session_records",
    )
    session_key = models.CharField(max_length=40, unique=True, db_index=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(default=timezone.now)
    is_active = models.BooleanField(default=True)

    class Meta:
        ordering = ["-last_seen_at"]
        verbose_name = "Sessao de Usuario"
        verbose_name_plural = "Sessoes de Usuario"

    def __str__(self) -> str:
        return f"{self.user} - {self.session_key[:8]}..."
