"""Formularios do CTF Manager: plataformas/categorias e maquinas."""

from django import forms
from .models import Machine, PlatformCategory


class PlatformForm(forms.ModelForm):
    class Meta:
        model = PlatformCategory
        fields = ["name", "description"]
        widgets = {
            "name": forms.TextInput(
                attrs={
                    "class": "rv-input",
                    "placeholder": "Ex: OffSec Proving Grounds, Root-Me...",
                }
            ),
            "description": forms.TextInput(
                attrs={
                    "class": "rv-input",
                    "placeholder": "Descricao curta da plataforma ou categoria (opcional)",
                }
            ),
        }


class MachineForm(forms.ModelForm):
    class Meta:
        model = Machine
        fields = [
            "name",
            "platform",
            "target_host",
            "operating_system",
            "difficulty",
            "status",
            "started_at",
            "completed_at",
            "description",
            "tags",
            "notes",
        ]
        widgets = {
            "name": forms.TextInput(
                attrs={"class": "rv-input", "placeholder": "Ex: Agent-T, Bastion-AD..."}
            ),
            "platform": forms.Select(attrs={"class": "rv-input"}),
            "target_host": forms.TextInput(
                attrs={"class": "rv-input rv-mono", "placeholder": "10.10.11.42 ou alvo.htb"}
            ),
            "operating_system": forms.Select(attrs={"class": "rv-input"}),
            "difficulty": forms.Select(attrs={"class": "rv-input"}),
            "status": forms.Select(attrs={"class": "rv-input"}),
            "started_at": forms.DateInput(attrs={"class": "rv-input", "type": "date"}),
            "completed_at": forms.DateInput(attrs={"class": "rv-input", "type": "date"}),
            "description": forms.Textarea(
                attrs={
                    "class": "rv-input",
                    "rows": 3,
                    "placeholder": "Resumo do cenario, servicos ou objetivo do laboratorio...",
                }
            ),
            "tags": forms.TextInput(
                attrs={"class": "rv-input", "placeholder": "nmap, http, smb, privesc"}
            ),
            "notes": forms.Textarea(
                attrs={
                    "class": "rv-input",
                    "rows": 3,
                    "placeholder": "Observacoes iniciais ou lembretes...",
                }
            ),
        }

    def __init__(self, user, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["platform"].queryset = PlatformCategory.objects.filter(owner=user)
