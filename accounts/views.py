from django.conf import settings
"""Views de autenticacao, sessoes e recuperacao de senha."""

from django.contrib import messages
from django.contrib.auth import logout, update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import (
    LoginView,
    PasswordResetCompleteView,
    PasswordResetConfirmView,
    PasswordResetDoneView,
    PasswordResetView,
)
from django.http import HttpRequest, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse_lazy
from django.utils import timezone
from django.views.decorators.http import require_POST
from .forms import (
    RedVaultLoginForm,
    RedVaultPasswordChangeForm,
    RedVaultPasswordResetForm,
    RedVaultSetPasswordForm,
)
from .models import UserSessionRecord
from .security import clear_and_record_successful_login, record_failed_login


class RedVaultLoginView(LoginView):
    """View de login com protecao contra brute force e auditoria."""

    template_name = "accounts/login.html"
    authentication_form = RedVaultLoginForm
    redirect_authenticated_user = True

    def form_valid(self, form):
        response = super().form_valid(form)
        clear_and_record_successful_login(self.request, self.request.user)
        return response

    def form_invalid(self, form):
        username = form.data.get("username", "")
        if username:
            record_failed_login(self.request, str(username))
        return super().form_invalid(form)


@require_POST
@login_required
def logout_view(request: HttpRequest) -> HttpResponse:
    """Encerra a sessao atual com seguranca via POST."""
    current_key = request.session.session_key
    if current_key:
        UserSessionRecord.objects.filter(
            user=request.user,
            session_key=current_key,
        ).update(is_active=False, last_seen_at=timezone.now())
    logout(request)
    return redirect("accounts:login")


@login_required
def sessions_view(request: HttpRequest) -> HttpResponse:
    """Lista sessoes do usuario autenticado para gerenciamento e revogacao."""
    current_key = request.session.session_key
    if current_key:
        UserSessionRecord.objects.get_or_create(
            session_key=current_key,
            defaults={
                "user": request.user,
                "ip_address": request.META.get("REMOTE_ADDR"),
                "user_agent": request.META.get("HTTP_USER_AGENT", "")[:255],
                "is_active": True,
            },
        )

    sessions = UserSessionRecord.objects.filter(user=request.user)
    return render(
        request,
        "accounts/sessions.html",
        {
            "sessions": sessions,
            "current_session_key": current_key,
        },
    )


@require_POST
@login_required
def revoke_session_view(request: HttpRequest, session_id: int) -> HttpResponse:
    """Revoga uma sessao especifica pertencente ao usuario autenticado."""
    session_record = get_object_or_404(
        UserSessionRecord,
        id=session_id,
        user=request.user,
    )
    session_record.is_active = False
    session_record.last_seen_at = timezone.now()
    session_record.save(update_fields=["is_active", "last_seen_at"])

    if session_record.session_key == request.session.session_key:
        logout(request)
        return redirect("accounts:login")

    messages.success(request, "Sessao revogada com sucesso.")
    return redirect("accounts:sessions")


@require_POST
@login_required
def revoke_other_sessions_view(request: HttpRequest) -> HttpResponse:
    """Revoga todas as outras sessoes ativas do usuario, mantendo a atual."""
    current_key = request.session.session_key
    UserSessionRecord.objects.filter(user=request.user).exclude(
        session_key=current_key
    ).update(is_active=False, last_seen_at=timezone.now())

    messages.success(request, "Outras sessoes ativas foram encerradas.")
    return redirect("accounts:sessions")


@login_required
def password_change_view(request: HttpRequest) -> HttpResponse:
    """Permite ao usuario autenticado alterar sua senha e manter a sessao atual."""
    if request.method == "POST":
        form = RedVaultPasswordChangeForm(request.user, request.POST)
        if form.is_valid():
            user = form.save()
            update_session_auth_hash(request, user)
            messages.success(request, "Senha atualizada com seguranca.")
            return redirect("accounts:sessions")
    else:
        form = RedVaultPasswordChangeForm(request.user)

    return render(request, "accounts/password_change.html", {"form": form})


class RedVaultPasswordResetView(PasswordResetView):
    template_name = "accounts/password_reset_form.html"
    form_class = RedVaultPasswordResetForm
    email_template_name = "accounts/password_reset_email.txt"
    subject_template_name = "accounts/password_reset_subject.txt"
    success_url = reverse_lazy("accounts:password_reset_done")


class RedVaultPasswordResetDoneView(PasswordResetDoneView):
    template_name = "accounts/password_reset_done.html"


class RedVaultPasswordResetConfirmView(PasswordResetConfirmView):
    template_name = "accounts/password_reset_confirm.html"
    form_class = RedVaultSetPasswordForm
    success_url = reverse_lazy("accounts:password_reset_complete")


class RedVaultPasswordResetCompleteView(PasswordResetCompleteView):
    template_name = "accounts/password_reset_complete.html"


from django.contrib.auth import login as auth_login
from django.shortcuts import render
from .forms import RedVaultRegisterForm


def register_view(request):
    """Cria uma nova conta de usuario e autentica no workspace."""
    if request.user.is_authenticated:
        return redirect(settings.LOGIN_REDIRECT_URL)

    if request.method == "POST":
        form = RedVaultRegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            auth_login(request, user)
            return redirect(settings.LOGIN_REDIRECT_URL)
    else:
        form = RedVaultRegisterForm()

    return render(request, "accounts/register.html", {"form": form})
