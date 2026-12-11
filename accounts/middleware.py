"""Middleware para exigir autenticacao por padrao e controlar sessoes."""

from django.conf import settings
from django.contrib.auth import logout
from django.shortcuts import redirect
from django.utils import timezone
from .models import UserSessionRecord

PUBLIC_PATHS = {
    "/health/",
    "/accounts/login/",
    "/accounts/register/",
    "/accounts/password-reset/",
    "/accounts/password-reset/done/",
    "/accounts/password-reset/complete/",
}

PUBLIC_PREFIXES = (
    "/accounts/reset/",
    "/static/",
)


class AuthenticationRequiredMiddleware:
    """Bloqueia acesso anonimo a rotas privadas e valida revogacao de sessao."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path

        is_public = path in PUBLIC_PATHS or path.startswith(PUBLIC_PREFIXES)

        if request.user.is_authenticated:
            session_key = request.session.session_key
            if session_key:
                record = UserSessionRecord.objects.filter(
                    user=request.user,
                    session_key=session_key,
                ).first()
                if record and not record.is_active:
                    logout(request)
                    return redirect(settings.LOGIN_URL)
                if record:
                    now = timezone.now()
                    if (now - record.last_seen_at).total_seconds() > 60:
                        record.last_seen_at = now
                        record.save(update_fields=["last_seen_at"])
        elif not is_public:
            login_url = f"{settings.LOGIN_URL}?next={path}"
            return redirect(login_url)

        return self.get_response(request)
