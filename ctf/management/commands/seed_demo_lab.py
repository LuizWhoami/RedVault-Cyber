"""Cria exemplos realistas de maquinas, etapas, checklists e evidencias para teste."""

import base64
from pathlib import Path
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from ctf.models import Machine, PlatformCategory
from evidence.models import EvidenceItem, generate_secure_storage_name
from workspace.models import StageChecklistItem, WorkspaceStage

# PNG minimo valido de 1x1 pixel para testes visuais reais na galeria de evidencias
TINY_PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


class Command(BaseCommand):
    help = "Gera exemplos realistas de CTFs, etapas do workspace, checklists e evidencias."

    def add_arguments(self, parser):
        parser.add_argument(
            "--username",
            default="",
            help="Nome de usuario dono dos exemplos (se omitido, usa o primeiro usuario existente).",
        )

    def _write_private_file(self, machine: Machine, content_bytes: bytes, ext: str, mime: str):
        storage_name = generate_secure_storage_name(f"demo{ext}", ext)
        target_dir = Path(settings.PRIVATE_MEDIA_ROOT) / "evidences" / f"machine_{machine.id}"
        target_dir.mkdir(parents=True, exist_ok=True)
        full_path = target_dir / storage_name
        full_path.write_bytes(content_bytes)
        return storage_name, mime, len(content_bytes), ext in {".png", ".jpg", ".jpeg", ".webp", ".gif"}

    def handle(self, *args, **options):
        User = get_user_model()
        username = options["username"].strip()

        if username:
            user = User.objects.filter(username=username).first()
            if not user:
                raise CommandError(f"Usuario '{username}' nao encontrado.")
        else:
            user = User.objects.order_by("id").first()
            if not user:
                raise CommandError("Nenhum usuario encontrado. Crie um antes com createsafeadmin.")

        PlatformCategory.ensure_defaults_for_user(user)
        thm = PlatformCategory.objects.get(owner=user, slug="tryhackme")
        htb = PlatformCategory.objects.get(owner=user, slug="hack-the-box")
        priv = PlatformCategory.objects.get(owner=user, slug="ctfs-privados")
        own = PlatformCategory.objects.get(owner=user, slug="laboratorios-proprios")

        vulnhub, _ = PlatformCategory.objects.get_or_create(
            owner=user,
            slug="vulnhub",
            defaults={"name": "VulnHub", "description": "Imagens de VMs para pratica local de pentest."},
        )

        samples = [
            {
                "name": "Agent-T",
                "platform": htb,
                "target_host": "10.10.11.42",
                "operating_system": "linux",
                "difficulty": "easy",
                "status": "in_progress",
                "started_at": timezone.localdate(),
                "description": "Alvo Linux com servico HTTP e possivel exposicao de endpoint/parametro.",
                "tags": "nmap, http, fuzzing, privesc",
                "notes": "Verificar resolucao de hostname e headers HTTP iniciais.",
                "stage_notes": {
                    "Reconhecimento": (
                        "Host `10.10.11.42` responde a ICMP e possui portas 22 (SSH) e 80 (HTTP) abertas.",
                        "nmap -sC -sV -T4 10.10.11.42",
                        True,
                        ["Validar banner HTTP e cabecalhos", "Checar robots.txt e sitemap.xml"],
                    ),
                    "Enumeração": (
                        "Diretorio `/assets/` e subdominio potencial identificados durante enumeracao.",
                        "feroxbuster -u http://10.10.11.42 -w /usr/share/wordlists/dirb/common.txt",
                        False,
                        ["Mapear parametros GET/POST", "Testar metodos HTTP OPTIONS/PUT"],
                    ),
                },
                "evidences": [
                    ("Reconhecimento", "enum", "Portas 22 e 80 abertas", "Captura de referencia da varredura inicial no alvo.", TINY_PNG_BYTES, ".png", "image/png"),
                    ("Enumeração", "enum", "Log de enumeracao de rotas", "Saida resumida de rotas observadas durante enumeracao web.", b"GET / HTTP/1.1 -> 200 OK\nGET /robots.txt -> 404 Not Found\n", ".log", "text/plain"),
                ],
            },
            {
                "name": "Bastion-AD",
                "platform": priv,
                "target_host": "10.10.10.192",
                "operating_system": "ad",
                "difficulty": "medium",
                "status": "in_progress",
                "started_at": timezone.localdate(),
                "description": "Ambiente Active Directory com SMB, LDAP e Kerberos para pratica de enumeracao de dominio.",
                "tags": "active-directory, smb, kerberos, ldap",
                "notes": "Sincronizar relogio antes de testes Kerberos.",
                "stage_notes": {
                    "Reconhecimento": (
                        "Controlador de dominio em `10.10.10.192` com servicos de diretorio e compartilhamentos.",
                        "nmap -p 53,88,135,139,389,445,636 -sV 10.10.10.192",
                        True,
                        ["Confirmar nome do dominio AD", "Verificar acesso anonimo ou sessao nula"],
                    ),
                },
                "evidences": [],
            },
            {
                "name": "Legacy-Web",
                "platform": vulnhub,
                "target_host": "192.168.56.101",
                "operating_system": "web",
                "difficulty": "easy",
                "status": "completed",
                "started_at": timezone.localdate(),
                "completed_at": timezone.localdate(),
                "description": "Aplicacao web vulneravel em laboratorio local para validacao de fluxo completo.",
                "tags": "web, sqli, privesc, lab-local",
                "notes": "Laboratorio concluido com documentacao revisada.",
                "stage_notes": {
                    "Reconhecimento": ("Alvo local `192.168.56.101` mapeado.", "nmap -sV 192.168.56.101", True, ["Mapear portas"]),
                    "Enumeração": ("Rotas administrativas e parametros mapeados.", "dirsearch -u http://192.168.56.101", True, ["Listar endpoints"]),
                    "Exploração": ("Falha validada em ambiente de laboratorio.", "# Validacao controlada em lab", True, ["Reproduzir PoC em lab"]),
                    "Conclusão": ("Fluxo completo registrado e revisado.", "# Resumo final", True, ["Revisar evidencias"]),
                },
                "evidences": [
                    ("Conclusão", "general", "Evidencia de conclusao do lab", "Registro visual de conclusao do laboratorio local.", TINY_PNG_BYTES, ".png", "image/png"),
                ],
            },
            {
                "name": "Vault-Zero",
                "platform": thm,
                "target_host": "10.10.11.88",
                "operating_system": "linux",
                "difficulty": "hard",
                "status": "not_started",
                "description": "Desafio Linux ainda nao iniciado para fila de estudos.",
                "tags": "tryhackme, linux, hard",
                "notes": "Iniciar apos concluir o laboratorio ativo.",
                "stage_notes": {},
                "evidences": [],
            },
            {
                "name": "Lab-Docker-Sec",
                "platform": own,
                "target_host": "172.18.0.10",
                "operating_system": "linux",
                "difficulty": "medium",
                "status": "in_progress",
                "started_at": timezone.localdate(),
                "description": "Container de laboratorio proprio para testes de configuracao e permissao.",
                "tags": "docker, linux, lab",
                "notes": "Ambiente isolado na rede Docker de testes.",
                "stage_notes": {},
                "evidences": [],
            },
        ]

        for item in samples:
            machine, _ = Machine.objects.update_or_create(
                owner=user,
                name=item["name"],
                defaults={
                    "platform": item["platform"],
                    "target_host": item["target_host"],
                    "operating_system": item["operating_system"],
                    "difficulty": item["difficulty"],
                    "status": item["status"],
                    "started_at": item.get("started_at"),
                    "completed_at": item.get("completed_at"),
                    "description": item["description"],
                    "tags": item["tags"],
                    "notes": item["notes"],
                    "last_accessed_at": timezone.now(),
                },
            )
            WorkspaceStage.ensure_default_stages(machine)

            for stage_title, (notes, code, done, checks) in item["stage_notes"].items():
                stage = WorkspaceStage.objects.filter(machine=machine, title=stage_title).first()
                if stage:
                    stage.markdown_notes = notes
                    stage.code_blocks = code
                    stage.is_completed = done
                    stage.save()

                    for idx, chk_label in enumerate(checks, start=1):
                        StageChecklistItem.objects.get_or_create(
                            stage=stage,
                            label=chk_label,
                            defaults={"order": idx, "is_checked": done},
                        )

            for stage_title, cat, finding, desc, raw_bytes, ext, mime in item["evidences"]:
                stage = WorkspaceStage.objects.filter(machine=machine, title=stage_title).first()
                if not EvidenceItem.objects.filter(machine=machine, finding=finding).exists():
                    storage_name, detected_mime, size, is_img = self._write_private_file(
                        machine, raw_bytes, ext, mime
                    )
                    EvidenceItem.objects.create(
                        machine=machine,
                        stage=stage,
                        category=cat,
                        finding=finding,
                        description=desc,
                        captured_at=timezone.now(),
                        storage_filename=storage_name,
                        mime_type=detected_mime,
                        file_size=size,
                        is_image=is_img,
                    )

        self.stdout.write(
            self.style.SUCCESS(f"Exemplos de laboratorio criados para o usuario '{user.get_username()}'.")
        )
