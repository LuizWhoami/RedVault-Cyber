"""Formularios do Modulo de Evidencias."""

from django import forms
from workspace.models import WorkspaceStage
from .models import EvidenceItem


class EvidenceUploadForm(forms.ModelForm):
    file = forms.FileField(
        label="Arquivo (screenshot PNG/JPG/WEBP/GIF ou anexo TXT/LOG/MD/PDF)",
        widget=forms.ClearableFileInput(attrs={"class": "rv-input"}),
    )

    class Meta:
        model = EvidenceItem
        fields = [
            "stage",
            "category",
            "finding",
            "description",
            "captured_at",
            "file",
        ]
        widgets = {
            "stage": forms.Select(attrs={"class": "rv-input"}),
            "category": forms.Select(attrs={"class": "rv-input"}),
            "finding": forms.TextInput(
                attrs={
                    "class": "rv-input",
                    "placeholder": "Ex: Servico SSH na porta 22, Credencial em config.php",
                }
            ),
            "description": forms.Textarea(
                attrs={
                    "class": "rv-input",
                    "rows": 3,
                    "placeholder": "Descreva o contexto da captura ou evidencia...",
                }
            ),
            "captured_at": forms.DateTimeInput(
                attrs={"class": "rv-input", "type": "datetime-local"}
            ),
        }

    def __init__(self, machine, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["stage"].queryset = WorkspaceStage.objects.filter(machine=machine).order_by("order", "id")
        self.fields["stage"].required = False
