"""Formularios de autenticacao do RedVault."""

from django import forms
from django.contrib.auth.forms import AuthenticationForm, PasswordChangeForm, PasswordResetForm, SetPasswordForm
from django.core.exceptions import ValidationError
from .security import get_client_ip, is_login_rate_limited


class RedVaultLoginForm(AuthenticationForm):
    """Formulario de login com verificacao de limite de tentativas."""

    username = forms.CharField(
        label="Usuario",
        max_length=150,
        widget=forms.TextInput(
            attrs={
                "autofocus": True,
                "autocomplete": "username",
                "placeholder": "Digite seu usuario",
                "class": "rv-input",
            }
        ),
    )
    password = forms.CharField(
        label="Senha",
        strip=False,
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "current-password",
                "placeholder": "Digite sua senha",
                "class": "rv-input",
            }
        ),
    )

    def __init__(self, request=None, *args, **kwargs):
        self.request = request
        super().__init__(request=request, *args, **kwargs)

    def clean(self):
        username = self.cleaned_data.get("username", "")
        ip_address = get_client_ip(self.request) if self.request else None

        if is_login_rate_limited(username, ip_address):
            raise ValidationError(
                "Muitas tentativas de login falhas. Aguarde alguns minutos antes de tentar novamente.",
                code="rate_limited",
            )

        return super().clean()


class RedVaultPasswordResetForm(PasswordResetForm):
    email = forms.EmailField(
        label="E-mail cadastrado",
        max_length=254,
        widget=forms.EmailInput(
            attrs={
                "autocomplete": "email",
                "placeholder": "seu-email@exemplo.com",
                "class": "rv-input",
            }
        ),
    )


class RedVaultSetPasswordForm(SetPasswordForm):
    new_password1 = forms.CharField(
        label="Nova senha",
        strip=False,
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "new-password",
                "placeholder": "Minimo de 10 caracteres",
                "class": "rv-input",
            }
        ),
    )
    new_password2 = forms.CharField(
        label="Confirmar nova senha",
        strip=False,
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "new-password",
                "placeholder": "Repita a nova senha",
                "class": "rv-input",
            }
        ),
    )


class RedVaultPasswordChangeForm(PasswordChangeForm):
    old_password = forms.CharField(
        label="Senha atual",
        strip=False,
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "current-password",
                "placeholder": "Digite sua senha atual",
                "class": "rv-input",
            }
        ),
    )
    new_password1 = forms.CharField(
        label="Nova senha",
        strip=False,
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "new-password",
                "placeholder": "Minimo de 10 caracteres",
                "class": "rv-input",
            }
        ),
    )
    new_password2 = forms.CharField(
        label="Confirmar nova senha",
        strip=False,
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "new-password",
                "placeholder": "Repita a nova senha",
                "class": "rv-input",
            }
        ),
    )


from django.contrib.auth import get_user_model
from django.contrib.auth.forms import UserCreationForm

UserModel = get_user_model()


class RedVaultRegisterForm(UserCreationForm):
    """Formulario de cadastro de novo usuario no RedVault."""

    username = forms.CharField(
        label="Usuario",
        max_length=150,
        widget=forms.TextInput(
            attrs={
                "autofocus": True,
                "autocomplete": "username",
                "placeholder": "Escolha um nome de usuario",
                "class": "rv-input",
            }
        ),
    )
    email = forms.EmailField(
        label="E-mail",
        required=True,
        widget=forms.EmailInput(
            attrs={
                "autocomplete": "email",
                "placeholder": "seu@email.com",
                "class": "rv-input",
            }
        ),
    )
    password1 = forms.CharField(
        label="Senha",
        strip=False,
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "new-password",
                "placeholder": "Crie uma senha forte",
                "class": "rv-input",
            }
        ),
    )
    password2 = forms.CharField(
        label="Confirmar senha",
        strip=False,
        widget=forms.PasswordInput(
            attrs={
                "autocomplete": "new-password",
                "placeholder": "Repita a senha",
                "class": "rv-input",
            }
        ),
    )

    class Meta(UserCreationForm.Meta):
        model = UserModel
        fields = ("username", "email")

    def clean_email(self):
        email = (self.cleaned_data.get("email") or "").strip().lower()
        if email and UserModel.objects.filter(email__iexact=email).exists():
            raise ValidationError("Ja existe uma conta cadastrada com este e-mail.")
        return email
