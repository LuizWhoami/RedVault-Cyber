"""Formularios para cadastro de ferramentas, tecnicas e comandos personalizados."""

from django import forms
from .models import CommandSnippet, PhaseCategory, Tool


class CustomToolForm(forms.ModelForm):
    class Meta:
        model = Tool
        fields = [
            "phase",
            "name",
            "category_label",
            "description",
            "purpose",
            "when_to_use",
            "basic_syntax",
            "parameters_notes",
            "usage_examples",
            "notes",
            "official_references",
            "tags",
        ]
        widgets = {
            "phase": forms.Select(attrs={"class": "rv-input"}),
            "name": forms.TextInput(attrs={"class": "rv-input", "placeholder": "Ex: Rustscan"}),
            "category_label": forms.TextInput(attrs={"class": "rv-input", "placeholder": "Ex: Varredura Rapida de Portas"}),
            "description": forms.Textarea(attrs={"class": "rv-input", "rows": 2}),
            "purpose": forms.Textarea(attrs={"class": "rv-input", "rows": 2}),
            "when_to_use": forms.Textarea(attrs={"class": "rv-input", "rows": 2}),
            "basic_syntax": forms.TextInput(attrs={"class": "rv-input", "placeholder": "rustscan -a {IP} -- -sC -sV"}),
            "parameters_notes": forms.Textarea(attrs={"class": "rv-input", "rows": 2}),
            "usage_examples": forms.Textarea(attrs={"class": "rv-input", "rows": 2}),
            "notes": forms.Textarea(attrs={"class": "rv-input", "rows": 2}),
            "official_references": forms.TextInput(attrs={"class": "rv-input", "placeholder": "https://..."}),
            "tags": forms.TextInput(attrs={"class": "rv-input", "placeholder": "ports, scan, enum"}),
        }


class CustomCommandForm(forms.ModelForm):
    class Meta:
        model = CommandSnippet
        fields = [
            "tool",
            "phase",
            "title",
            "level",
            "command_template",
            "explanation",
            "tags",
        ]
        widgets = {
            "tool": forms.Select(attrs={"class": "rv-input"}),
            "phase": forms.Select(attrs={"class": "rv-input"}),
            "title": forms.TextInput(attrs={"class": "rv-input", "placeholder": "Ex: Enumeracao de compartilhamentos SMB"}),
            "level": forms.Select(attrs={"class": "rv-input"}),
            "command_template": forms.Textarea(
                attrs={
                    "class": "rv-input rv-mono",
                    "rows": 2,
                    "placeholder": "smbclient -L //{IP}/ -N",
                }
            ),
            "explanation": forms.Textarea(attrs={"class": "rv-input", "rows": 2}),
            "tags": forms.TextInput(attrs={"class": "rv-input", "placeholder": "smb, enum"}),
        }


class CustomTechniqueForm(forms.Form):
    phase = forms.ModelChoiceField(
        queryset=PhaseCategory.objects.all(),
        label="Fase / Categoria",
        widget=forms.Select(attrs={"class": "rv-input"}),
    )
    title = forms.CharField(
        label="Titulo da tecnica",
        max_length=160,
        widget=forms.TextInput(attrs={"class": "rv-input", "placeholder": "Ex: SSTI em Jinja2"}),
    )
    summary = forms.CharField(
        label="Resumo",
        widget=forms.Textarea(attrs={"class": "rv-input", "rows": 2}),
    )
    details = forms.CharField(
        label="Detalhes e abordagem",
        required=False,
        widget=forms.Textarea(attrs={"class": "rv-input", "rows": 3}),
    )
    tags = forms.CharField(
        label="Tags",
        required=False,
        widget=forms.TextInput(attrs={"class": "rv-input", "placeholder": "ssti, web, templates"}),
    )
