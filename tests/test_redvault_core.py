"""Testes automatizados de autenticação, isolamento multiusuário, evidências e exportação."""

import io
import zipfile
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.urls import reverse
from ctf.models import Machine, PlatformCategory
from evidence.models import EvidenceItem
from workspace.models import WorkspaceStage

TINY_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc```\x00\x00"
    b"\x00\x02\x00\x01H\xaf\xa4q\x00\x00\x00\x00IEND\xaeB`\x82"
)


@override_settings(MEDIA_ROOT="/tmp/redvault_test_media", PRIVATE_MEDIA_ROOT="/tmp/redvault_test_private")
class RedVaultSecurityAndWorkflowTests(TestCase):
    def setUp(self):
        User = get_user_model()
        self.user_a = User.objects.create_user(username="alice", password="StrongPass!2026")
        self.user_b = User.objects.create_user(username="bob", password="StrongPass!2026")

        self.plat_a = PlatformCategory.objects.create(
            owner=self.user_a, name="HTB Lab", slug="htb-lab", is_default=False
        )
        self.machine_a = Machine.objects.create(
            owner=self.user_a,
            platform=self.plat_a,
            name="TargetAlpha",
            slug="targetalpha",
            target_host="10.10.11.50",
            operating_system="linux",
            difficulty="easy",
            status="in_progress",
        )
        WorkspaceStage.ensure_default_stages(self.machine_a)

    def test_unauthenticated_redirect_on_protected_routes(self):
        for url in [
            reverse("core:dashboard"),
            reverse("ctf:home"),
            reverse("knowledge:home"),
            reverse("workspace:home", args=[self.machine_a.slug]),
            reverse("evidence:gallery", args=[self.machine_a.slug]),
            reverse("exports:machine_markdown", args=[self.machine_a.slug]),
        ]:
            resp = self.client.get(url)
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/accounts/login/", resp["Location"])

    def test_anti_idor_blocks_other_user_workspace_and_exports(self):
        self.client.force_login(self.user_b)
        for resp in [
            self.client.get(reverse("workspace:home", args=[self.machine_a.slug])),
            self.client.get(reverse("evidence:gallery", args=[self.machine_a.slug])),
            self.client.get(reverse("exports:machine_markdown", args=[self.machine_a.slug])),
            self.client.get(reverse("exports:machine_zip", args=[self.machine_a.slug])),
        ]:
            self.assertEqual(resp.status_code, 404)

    def test_private_evidence_upload_and_authenticated_access(self):
        self.client.force_login(self.user_a)
        upload = SimpleUploadedFile("scan.png", TINY_PNG, content_type="image/png")
        resp = self.client.post(
            reverse("evidence:upload", args=[self.machine_a.slug]),
            data={
                "category": "recon",
                "finding": "Porta 80 aberta",
                "description": "Captura inicial do serviço HTTP",
                "file": upload,
            },
        )
        self.assertEqual(resp.status_code, 302)
        ev = EvidenceItem.objects.filter(machine=self.machine_a).first()
        self.assertIsNotNone(ev)
        self.assertTrue(ev.is_image)

        file_url = reverse("evidence:serve_file", args=[ev.id])
        self.assertEqual(self.client.get(file_url).status_code, 200)

        self.client.force_login(self.user_b)
        self.assertEqual(self.client.get(file_url).status_code, 404)

    def test_markdown_and_zip_export_for_owner(self):
        self.client.force_login(self.user_a)
        md_resp = self.client.get(reverse("exports:machine_markdown", args=[self.machine_a.slug]))
        self.assertEqual(md_resp.status_code, 200)
        self.assertIn("TargetAlpha", md_resp.content.decode("utf-8"))

        zip_resp = self.client.get(reverse("exports:machine_zip", args=[self.machine_a.slug]))
        self.assertEqual(zip_resp.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(zip_resp.content), "r") as zf:
            names = zf.namelist()
            self.assertIn(f"report_{self.machine_a.slug}.md", names)
