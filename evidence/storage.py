"""Validacao de uploads e armazenamento privado fora da webroot."""

from pathlib import Path
from django.conf import settings
from django.core.exceptions import ValidationError
from .models import generate_secure_storage_name

MAX_EVIDENCE_BYTES = 10 * 1024 * 1024  # 10 MB

ALLOWED_EXTENSIONS_MIME = {
    ".png": ("image/png", True),
    ".jpg": ("image/jpeg", True),
    ".jpeg": ("image/jpeg", True),
    ".webp": ("image/webp", True),
    ".gif": ("image/gif", True),
    ".txt": ("text/plain", False),
    ".log": ("text/plain", False),
    ".md": ("text/markdown", False),
    ".pdf": ("application/pdf", False),
}

IMAGE_SIGNATURES = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
)


def _detect_signature(header_bytes: bytes, ext: str) -> str | None:
    for sig, mime in IMAGE_SIGNATURES:
        if header_bytes.startswith(sig):
            return mime
    if ext == ".webp" and len(header_bytes) >= 12 and header_bytes[:4] == b"RIFF" and header_bytes[8:12] == b"WEBP":
        return "image/webp"
    if ext == ".pdf" and header_bytes.startswith(b"%PDF-"):
        return "application/pdf"
    if ext in {".txt", ".log", ".md"}:
        # Evita binarios executaveis disfarcados de texto
        if b"\x00" in header_bytes:
            return None
        return ALLOWED_EXTENSIONS_MIME[ext][0]
    return None


def save_private_evidence_file(uploaded_file, machine_id: int) -> dict:
    """Valida e salva um arquivo enviado no diretorio privado do usuario/maquina."""
    if uploaded_file is None:
        raise ValidationError("Nenhum arquivo foi enviado.")

    size = getattr(uploaded_file, "size", 0) or 0
    if size <= 0:
        raise ValidationError("O arquivo enviado esta vazio.")
    if size > MAX_EVIDENCE_BYTES:
        raise ValidationError("O arquivo excede o tamanho maximo permitido de 10 MB.")

    raw_name = Path(uploaded_file.name or "").name
    ext = Path(raw_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS_MIME:
        allowed_list = ", ".join(sorted(ALLOWED_EXTENSIONS_MIME.keys()))
        raise ValidationError(f"Extensao '{ext or 'desconhecida'}' nao permitida. Use: {allowed_list}.")

    declared_mime, is_image = ALLOWED_EXTENSIONS_MIME[ext]

    uploaded_file.seek(0)
    header = uploaded_file.read(32)
    uploaded_file.seek(0)

    detected_mime = _detect_signature(header, ext)
    if not detected_mime:
        raise ValidationError("O conteudo ou assinatura do arquivo nao corresponde a um formato seguro permitido.")

    safe_name = generate_secure_storage_name(raw_name, ext)
    target_dir = Path(settings.PRIVATE_MEDIA_ROOT) / "evidences" / f"machine_{machine_id}"
    target_dir.mkdir(parents=True, exist_ok=True)
    target_path = (target_dir / safe_name).resolve()

    if not str(target_path).startswith(str(target_dir.resolve())):
        raise ValidationError("Caminho de destino invalido.")

    written = 0
    with open(target_path, "wb") as dst:
        for chunk in uploaded_file.chunks():
            written += len(chunk)
            if written > MAX_EVIDENCE_BYTES:
                dst.close()
                target_path.unlink(missing_ok=True)
                raise ValidationError("O arquivo excede o tamanho maximo de 10 MB durante o envio.")
            dst.write(chunk)

    return {
        "storage_filename": safe_name,
        "mime_type": detected_mime or declared_mime,
        "file_size": written,
        "is_image": is_image,
        "full_path": target_path,
    }


def resolve_private_evidence_path(machine_id: int, storage_filename: str) -> Path:
    """Resolve com seguranca o caminho absoluto de uma evidencia privada."""
    clean_name = Path(storage_filename).name
    if clean_name != storage_filename or "/" in storage_filename or "\\" in storage_filename:
        raise ValidationError("Nome de arquivo invalido.")

    base_dir = (Path(settings.PRIVATE_MEDIA_ROOT) / "evidences" / f"machine_{machine_id}").resolve()
    file_path = (base_dir / clean_name).resolve()

    if not str(file_path).startswith(str(base_dir)):
        raise ValidationError("Acesso a caminho fora do diretorio autorizado bloqueado.")

    return file_path
