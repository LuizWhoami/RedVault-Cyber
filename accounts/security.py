"""Helpers de seguranca para autenticacao, brute force e sessoes."""

import hashlib
import logging
from django.core.cache import cache
from django.http import HttpRequest
from django.utils import timezone
from .models import LoginAttemptLog, UserSessionRecord

logger = logging.getLogger("redvault.auth")

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300  # 5 minutos


def get_client_ip(request: HttpRequest) -> str | None:
    """Obtem IP do cliente com cautela em relacao a cabecalhos."""
    remote_addr = request.META.get("REMOTE_ADDR", "").strip()
    return remote_addr or None


def get_user_agent(request: HttpRequest) -> str:
    """Retorna User-Agent truncado e sanitizado para log."""
    raw_ua = request.META.get("HTTP_USER_AGENT", "")
    return "".join(ch for ch in raw_ua if ch.isprintable())[:255]


def _rate_limit_key(username: str, ip_address: str | None) -> str:
    normalized_user = username.strip().lower()
    raw_id = f"{normalized_user}:{ip_address or 'unknown'}"
    digest = hashlib.sha256(raw_id.encode("utf-8")).hexdigest()
    return f"redvault:login_lock:{digest}"


def is_login_rate_limited(username: str, ip_address: str | None) -> bool:
    """Verifica se o par usuario+IP excedeu o limite de tentativas falhas."""
    if not username.strip():
        return False
    attempts = cache.get(_rate_limit_key(username, ip_address), 0)
    return int(attempts) >= MAX_FAILED_ATTEMPTS


def record_failed_login(request: HttpRequest, username: str) -> None:
    """Incrementa contador de falhas e grava log de auditoria."""
    ip_address = get_client_ip(request)
    user_agent = get_user_agent(request)
    key = _rate_limit_key(username, ip_address)

    current = int(cache.get(key, 0)) + 1
    cache.set(key, current, timeout=LOCKOUT_SECONDS)

    LoginAttemptLog.objects.create(
        username_attempt=username[:150],
        ip_address=ip_address,
        user_agent=user_agent,
        success=False,
    )
    logger.warning(
        "Falha de login para usuario='%s' ip='%s' tentativa=%d",
        username[:150],
        ip_address or "unknown",
        current,
    )


def clear_and_record_successful_login(request: HttpRequest, user) -> None:
    """Limpa bloqueio temporario, registra sucesso e cria/atualiza sessao."""
    ip_address = get_client_ip(request)
    user_agent = get_user_agent(request)
    key = _rate_limit_key(user.get_username(), ip_address)
    cache.delete(key)

    LoginAttemptLog.objects.create(
        username_attempt=user.get_username()[:150],
        ip_address=ip_address,
        user_agent=user_agent,
        success=True,
    )

    if not request.session.session_key:
        request.session.save()

    session_key = request.session.session_key
    UserSessionRecord.objects.update_or_create(
        session_key=session_key,
        defaults={
            "user": user,
            "ip_address": ip_address,
            "user_agent": user_agent,
            "last_seen_at": timezone.now(),
            "is_active": True,
        },
    )
    logger.info(
        "Login bem-sucedido para usuario='%s' ip='%s' sessao='%s'",
        user.get_username(),
        ip_address or "unknown",
        session_key[:8],
    )
