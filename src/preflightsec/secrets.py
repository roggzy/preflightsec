"""Find credentials in text. Matches are always redacted before being reported."""

from __future__ import annotations

import base64
import json
import re
from typing import Iterator, NamedTuple


class Secret(NamedTuple):
    name: str
    redacted: str
    offset: int
    severity: str  # "" means: use the default severity of the reporting rule


# (name, pattern, severity override)
_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (name, re.compile(pattern), severity)
    for name, pattern, severity in [
        ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}", ""),
        ("OpenAI API key", r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{48}\b", ""),
        ("OpenRouter API key", r"\bsk-or-v1-[a-f0-9]{40,}", ""),
        ("Stripe live secret key", r"\b[sr]k_live_[A-Za-z0-9]{16,}", ""),
        ("Stripe test secret key", r"\b[sr]k_test_[A-Za-z0-9]{16,}", "medium"),
        ("Stripe webhook secret", r"\bwhsec_[A-Za-z0-9+/=]{24,}", ""),
        ("Shopify admin API access token", r"\bshpat_[A-Za-z0-9]{16,}", ""),
        ("Supabase secret key", r"\bsb_secret_[A-Za-z0-9_-]{16,}", ""),
        ("AWS access key ID", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", ""),
        ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{50,}", ""),
        ("GitLab token", r"\bglpat-[A-Za-z0-9_-]{20,}", ""),
        ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b", ""),
        ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{20,}", ""),
        ("SendGrid API key", r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,}", ""),
        ("Resend API key", r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{20,}", ""),
        ("Hugging Face token", r"\bhf_[A-Za-z0-9]{32,}", ""),
        ("Groq API key", r"\bgsk_[A-Za-z0-9]{40,}", ""),
        ("Replicate token", r"\br8_[A-Za-z0-9]{30,}", ""),
        ("Telegram bot token", r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b", ""),
        ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----(?=[\s\\nr]*[A-Za-z0-9+/]{40})", ""),
        ("Database URL with password",
         r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^\s:/@\"'`<>${}]*:[^\s@\"'`<>${}]{3,}@[^\s\"'`<>${}/]+", ""),
        # Browser keys such as Firebase's are public by design; an unrestricted one still costs money.
        ("Google API key (check that it is restricted in Google Cloud)", r"\bAIza[A-Za-z0-9_-]{35}", "low"),
    ]
]

_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
_PLACEHOLDER = re.compile(
    r"x{5,}|\*{3,}|\.{3}|your[-_]|example|placeholder|change[-_]?me|dummy|<[^>]+>|(.)\1{9,}", re.I)
_LOCAL_DB = re.compile(r"@(?:localhost|127\.0\.0\.1|db|postgres|mysql|redis|host)(?::|$)", re.I)


def redact(value: str) -> str:
    """Keep just enough to recognise which key it is."""
    if "://" in value:
        return re.sub(r":[^:@/]+@", ":****@", value)
    if value.startswith("-----BEGIN"):
        return "-----BEGIN PRIVATE KEY----- ****"
    return f"{value[:8]}****{value[-3:]}" if len(value) > 20 else f"{value[:4]}****"


_ASSIGNED = re.compile(
    r"((?:secret|passw(?:or)?d|token|api_?key)\w*[\"']?\s*(?:[:=]|\|\||\?\?)\s*[\"'])[^\"'\n]{4,}(?=[\"'])", re.I)
_SIGNED = re.compile(r"(\bjwt\.(?:sign|verify)\([^\n]*?,\s*[\"'])[^\"'\n]+(?=[\"'])")


def mask(text: str) -> str:
    """Remove anything that could be a credential, so source lines can be shown in a report."""
    for _, pattern, _ in _PATTERNS:
        text = pattern.sub(lambda m: redact(m.group()), text)
    text = _JWT.sub(lambda m: redact(m.group()), text)
    text = re.sub(r"(://[^\s:/@]*:)[^\s@/]+(?=@)", r"\1****", text)
    return _SIGNED.sub(r"\1****", _ASSIGNED.sub(r"\1****", text))


def decode_jwt(token: str) -> dict:
    try:
        payload = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return data if isinstance(data, dict) else {}
    except (ValueError, IndexError):
        return {}


def find_secrets(text: str) -> Iterator[Secret]:
    for name, pattern, severity in _PATTERNS:
        for match in pattern.finditer(text):
            value = match.group()
            if _PLACEHOLDER.search(value) or ("://" in value and _LOCAL_DB.search(value)):
                continue
            yield Secret(name, redact(value), match.start(), severity)
    for match in _JWT.finditer(text):
        # Supabase "anon" JWTs are meant to be public; only the admin one is a leak.
        if decode_jwt(match.group()).get("role") == "service_role":
            yield Secret("Supabase service_role (admin) key", redact(match.group()), match.start(), "critical")


def find_supabase(text: str) -> tuple[str, str] | None:
    """Return (project URL, public key) if the text configures a Supabase client."""
    url = re.search(r"https://[a-z0-9]{20}\.supabase\.co", text)
    key = re.search(r"\bsb_publishable_[A-Za-z0-9_-]{16,}", text)
    public = key.group() if key else next(
        (m.group() for m in _JWT.finditer(text) if decode_jwt(m.group()).get("role") == "anon"), "")
    return (url.group(), public) if url and public else None
