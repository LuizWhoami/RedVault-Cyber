from django import forms
from .models import StudyFolder, StudyNote


class StudyFolderForm(forms.ModelForm):
    class Meta:
        model = StudyFolder
        fields = ["name", "description"]
        widgets = {
            "name": forms.TextInput(attrs={"class": "rv-input", "placeholder": "Ex: Active Directory, PrivEsc Linux"}),
            "description": forms.TextInput(attrs={"class": "rv-input", "placeholder": "Descricao curta (opcional)"}),
        }


class StudyNoteForm(forms.ModelForm):
    class Meta:
        model = StudyNote
        fields = ["title", "folder", "tags", "markdown_content"]
        widgets = {
            "title": forms.TextInput(attrs={"class": "rv-input", "placeholder": "Titulo da nota"}),
            "folder": forms.Select(attrs={"class": "rv-input"}),
            "tags": forms.TextInput(attrs={"class": "rv-input", "placeholder": "kerberos, bloodhound, privesc"}),
            "markdown_content": forms.Textarea(
                attrs={
                    "class": "rv-input rv-mono rv-study-editor",
                    "rows": 18,
                    "placeholder": "# Titulo\n\n- Ponto tecnico\n\n```bash\nwhoami\n```",
                }
            ),
        }

    def __init__(self, *args, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        if user is not None:
            self.fields["folder"].queryset = StudyFolder.objects.filter(owner=user)
        self.fields["folder"].required = False
