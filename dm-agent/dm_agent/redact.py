"""Redactor de secretos. SEGUNDA barrera: la primera es la etiqueta de
sensibilidad (por omisión 'confidential')."""
import re

_PATTERNS = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("API_KEY", re.compile(r"\b(?:sk|nvapi|gsk|xox[bp])[-_][A-Za-z0-9_\-]{16,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("BEARER", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}")),
    ("SECRET_ASSIGN", re.compile(
        r"(?i)\b([A-Za-z0-9_]*(?:secret|passwd|password|token|api[_-]?key|private[_-]?key)[A-Za-z0-9_]*)\s*[:=]\s*(['\"]?)[^\s'\"]{6,}\2")),
    ("INTERNAL_IP", re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")),
]


def redact(text: str):
    """Devuelve (texto_redactado, nº_de_reemplazos)."""
    n = 0
    for label, rx in _PATTERNS:
        def sub(m, label=label):
            nonlocal n
            n += 1
            if label == "SECRET_ASSIGN":
                return f"{m.group(1)}=[REDACTED:{label}]"
            return f"[REDACTED:{label}]"
        text = rx.sub(sub, text)
    return text, n
