"""Formulários do Pentest Workspace."""

from django import forms
from .models import StageChecklistItem, WorkspaceStage


class StageContentForm(forms.ModelForm):
    class Meta:
        model = WorkspaceStage
        fields = [
            "title",
            "is_completed",
            "markdown_notes",
            "code_blocks",
            "tags",
            "observations",
            "links",
        ]
        widgets = {
            "title": forms.TextInput(attrs={"class": "rv-input"}),
            "is_completed": forms.CheckboxInput(attrs={"style": "width: auto; accent-color: var(--rv-accent);"}),
            "markdown_notes": forms.Textarea(
                attrs={
                    "class": "rv-input rv-mono",
                    "rows": 10,
                    "placeholder": "# Descobertas\n\nRegistre hipóteses, achados e evidências em Markdown...",
                }
            ),
            "code_blocks": forms.Textarea(
                attrs={
                    "class": "rv-input rv-mono",
                    "rows": 6,
                    "placeholder": "nmap -sC -sV -T4 10.10.10.10",
                }
            ),
            "tags": forms.TextInput(attrs={"class": "rv-input", "placeholder": "nmap, http, privesc"}),
            "observations": forms.Textarea(attrs={"class": "rv-input", "rows": 3}),
            "links": forms.Textarea(
                attrs={
                    "class": "rv-input rv-mono",
                    "rows": 3,
                    "placeholder": "https://book.hacktricks.xyz/...\nhttps://gtfobins.github.io/...",
                }
            ),
        }


class NewStageForm(forms.Form):
    title = forms.CharField(
        label="Nome da nova etapa",
        max_length=140,
        widget=forms.TextInput(
            attrs={"class": "rv-input", "placeholder": "Ex: Pivoting / Túnel SSH"}
        ),
    )


class ChecklistItemForm(forms.ModelForm):
    class Meta:
        model = StageChecklistItem
        fields = ["label"]
        widgets = {
            "label": forms.TextInput(
                attrs={
                    "class": "rv-input",
                    "placeholder": "Novo item de verificação para esta etapa...",
                }
            ),
        }
