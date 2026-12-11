"""Rotas de autenticacao do RedVault."""

from django.urls import path
from . import views

app_name = "accounts"

urlpatterns = [
    path("login/", views.RedVaultLoginView.as_view(), name="login"),
    path("register/", views.register_view, name="register"),
    path("logout/", views.logout_view, name="logout"),
    path("sessions/", views.sessions_view, name="sessions"),
    path("sessions/<int:session_id>/revoke/", views.revoke_session_view, name="revoke_session"),
    path("sessions/revoke-others/", views.revoke_other_sessions_view, name="revoke_other_sessions"),
    path("password-change/", views.password_change_view, name="password_change"),
    path(
        "password-reset/",
        views.RedVaultPasswordResetView.as_view(),
        name="password_reset",
    ),
    path(
        "password-reset/done/",
        views.RedVaultPasswordResetDoneView.as_view(),
        name="password_reset_done",
    ),
    path(
        "reset/<uidb64>/<token>/",
        views.RedVaultPasswordResetConfirmView.as_view(),
        name="password_reset_confirm",
    ),
    path(
        "password-reset/complete/",
        views.RedVaultPasswordResetCompleteView.as_view(),
        name="password_reset_complete",
    ),
]
