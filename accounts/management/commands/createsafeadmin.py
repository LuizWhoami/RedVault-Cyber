"""Comando seguro para criar o primeiro superusuário do RedVault."""

import getpass
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = "Cria um superusuario com validacao forte de senha sem expor credenciais na linha de comando."

    def add_arguments(self, parser):
        parser.add_argument("--username", required=True, help="Nome de usuario do administrador")
        parser.add_argument("--email", default="", help="E-mail do administrador")

    def handle(self, *args, **options):
        User = get_user_model()
        username = options["username"].strip()
        email = options["email"].strip()

        if not username:
            raise CommandError("O nome de usuario nao pode ser vazio.")

        if User.objects.filter(username=username).exists():
            raise CommandError(f"O usuario '{username}' ja existe.")

        password = getpass.getpass("Senha do administrador: ")
        password_confirm = getpass.getpass("Confirmar senha: ")

        if not password or password != password_confirm:
            raise CommandError("As senhas estao vazias ou nao coincidem.")

        temp_user = User(username=username, email=email)
        try:
            validate_password(password, user=temp_user)
        except ValidationError as exc:
            raise CommandError("Senha rejeitada pela politica de seguranca: " + "; ".join(exc.messages)) from exc

        User.objects.create_superuser(username=username, email=email, password=password)
        self.stdout.write(self.style.SUCCESS(f"Superusuario '{username}' criado com sucesso."))
