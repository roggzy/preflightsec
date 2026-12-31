"""Find API endpoints in source code and check what each one is missing.

This reads code as text, so it can only say "no login check is visible here".
Everything it reports is therefore marked for review.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterator

_JS_TOKENS = re.compile(
    r"(\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|(?<!:)//[^\n]*|/\*(?:.*?\*/|.*)", re.S)
_PY_TOKENS = re.compile(
    r"(\"\"\".*?\"\"\"|'''.*?'''|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')|#[^\n]*", re.S)

_ROUTE_FILE = re.compile(r"(?:^|/)app/(.*)route\.[jt]sx?$|(?:^|/)routes/(.*)\+server\.[jt]s$")
_WHOLE_FILE = re.compile(r"(?:^|/)pages/(api/.*)\.[jt]sx?$|(?:^|/)(api/.*)\.[jt]s$")
_HANDLER = re.compile(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b")
_EXPRESS = re.compile(r"\b(?:app|router|server|fastify|api|\w+Router)\.(get|post|put|patch|delete)\(\s*[\"'`](/[^\"'`]*)[\"'`]\s*,")
_PYTHON = re.compile(r"^@\w+\.(get|post|put|patch|delete|route)\(\s*[\"']([^\"']*)[\"']([^\n]*)", re.M)
_ACTION = re.compile(r"export\s+(?:async\s+function\s+(\w+)|const\s+(\w+)\s*=)")

_AUTH = re.compile(
    r"auth(?!or(?:s|ed|Id|_id|Name|\b))|session(?!s\b)|getUser|current_?user|token(?!s|iz)|clerk|verify|signature|constructEvent"
    r"|(?:require|ensure|check|assert|with)_?(?:\w*_?)(?:user|admin|login|role|access)|login_required|permission|api[-_]?key"
    r"|CRON_SECRET", re.I)
_ROLE = re.compile(r"\broles?\b|[._]role|is_?admin|admin_?only|permission|is_?staff|superuser|\bcan[A-Z(]"
                   r"|(?:require|ensure|check|assert|with)_?admin", re.I)
_OWNER = re.compile(
    r"user_?id|owner|author_?id|created_?by|user\??\.(?:id|sub|email)|(?:org|organization|team|tenant|workspace)_?id|auth\.uid", re.I)
_PUBLIC = re.compile(r"log-?in|sign-?(?:in|up)|register|auth(?!or)|contact|health|webhook|callback|newsletter|csp-report", re.I)
_ADMIN = re.compile(r"(?:^|[^a-z])admin(?:$|[^a-z])", re.I)

_PARAM = re.compile(r"\[\w+\]|:\w+|\{\w+\}|<(?:\w+:)?\w+>")
_BODY_ID = re.compile(r"params\??\.\w*id\b|body\??\.\w*id\b|searchParams\.get\(\s*[\"']\w*id[\"']", re.I)
_DB_BY_ID = re.compile(
    r"\.(?:findUnique|findFirst|findById\w*|findOne\w*|findByPk|update\w*|delete\w*|destroy|filter_by|get_or_404)\("
    r"|\.eq\(\s*[\"']id[\"']|where\s+id\s*=|get_object_or_404", re.I)
_WRITES_DB = re.compile(
    r"\.(?:create|createMany|insert|insertOne|insertMany|update|updateOne|updateMany|upsert|delete|deleteOne|deleteMany|destroy)\("
    r"|\b(?:insert\s+into|delete\s+from|update\s+\w+\s+set)\b", re.I)
_READS_BODY = re.compile(r"await\s+\w+\.(?:json|formData)\(\)|\breq(?:uest)?\.body\b|\brequest\.(?:json|form|get_json)\b")
_VALIDATES = re.compile(
    r"zod|\bz\.\w+\(|yup|\bjoi\b|valibot|\bajv\b|safeParse|(?<!JSON)\.parse\(|validat|schema|\btypeof\s|BaseModel|pydantic"
    r"|isInteger|marshmallow|sanitiz", re.I)

_AI_CALL = re.compile(
    r"chat\.completions\.create|\bresponses\.create|\bmessages\.(?:create|stream)|\b(?:generate|stream)(?:Text|Object)\("
    r"|images\.generate|replicate\.run|generateContent|api\.(?:openai|anthropic)\.com")
_TEXT_AI = re.compile(r"chat\.completions\.create|\bresponses\.create|\b(?:generate|stream)(?:Text|Object)\(|generateContent")
_TOKEN_CAP = re.compile(r"max_?(?:output_?|completion_?|new_?)?tokens", re.I)
_SENDS = re.compile(r"\bemails\.send\(|sendMail\(|sgMail\.send|\btwilio\b|messages\.create\(", re.I)
_GUESSABLE = re.compile(r"log-?in|sign-?(?:in|up)|register|password|reset|otp|verify|contact|send", re.I)
_RATE_LIMIT = re.compile(r"rate[-_ ]?limit|throttl|slowapi|flask_limiter|limiter|arcjet|too many requests|\b429\b", re.I)

_UPLOAD = re.compile(
    r"\bmulter\(|\bformidable\(|\bbusboy\(|request\.files\b|\bUploadFile\b|instanceof\s+(?:File|Blob)|\bas\s+(?:File|Blob)\b")
_UPLOAD_SIZE = re.compile(r"\.size\b|limits\s*:|fileSize|maxFileSize|content_length|max_?\w*_?(?:size|bytes)", re.I)
_UPLOAD_TYPE = re.compile(r"\.type\b|mimetype|fileFilter|content_type|allowed_?\w*|file-type|filetype|extname", re.I)

_SSRF_DIRECT = re.compile(
    r"\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?)\(\s*"
    r"(?:(?:req|request)\.(?:query|body|params)\b|[^\n,)]{0,80}searchParams\.get\()"
    r"|\b(?:requests|httpx)\.(?:get|post|put|patch|delete|head|request)\(\s*"
    r"request\.(?:args|form|values|json|query_params|GET|POST)\b"
    r"|\burllib\.request\.urlopen\(\s*request\.(?:args|form|values|json|GET|POST)\b"
)
_SSRF_ASSIGN = re.compile(
    r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:(?:req|request)\.(?:query|body|params)\b|[^\n;]{0,80}searchParams\.get\()"
    r"|\b(?:const|let|var)\s*\{\s*(\w+)\s*(?:[,}=])[^\n;]{0,80}=\s*(?:req|request)\.(?:query|body|params)\b"
    r"|^[ \t]*(\w+)[ \t]*=[ \t]*request\.(?:args|form|values|json|query_params|GET|POST)\b",
    re.M,
)
_SSRF_SAFE = re.compile(
    r"\b(?:allowed_?hosts?|allow_?list|white_?list|trusted_?hosts?|safe_?hosts?)\b"
    r"|\.hostname\s*(?:===?|in\b)|urlparse\([^\n]{0,80}\.hostname",
    re.I,
)


def blank_comments(text: str, python: bool = False) -> str:
    """Replace comments with spaces, so 'TODO: add auth' does not count as auth. Offsets stay the same."""
    def keep(match: re.Match[str]) -> str:
        return match.group() if match.group(1) else re.sub(r"[^\n]", " ", match.group())
    return (_PY_TOKENS if python else _JS_TOKENS).sub(keep, text)


@dataclass
class Endpoint:
    file: str
    offset: int
    method: str
    path: str
    code: str

    @property
    def writes(self) -> bool:
        return self.method != "GET"

    @property
    def label(self) -> str:
        return f"{self.method} {self.path}"


def _slices(pattern: re.Pattern[str], code: str) -> Iterator[tuple[re.Match[str], str]]:
    matches = list(pattern.finditer(code))
    for match, following in zip(matches, [*matches[1:], None]):
        yield match, code[match.start():following.start() if following else len(code)]


def find_endpoints(file: str, code: str) -> list[Endpoint]:
    if file.endswith(".py"):
        found = []
        for match, body in _slices(_PYTHON, code):
            method = match.group(1).upper()
            if method == "ROUTE":
                method = next((m for m in ("DELETE", "PUT", "PATCH", "POST") if m in match.group(3).upper()), "GET")
            found.append(Endpoint(file, match.start(), method, match.group(2), body))
        return found
    route = _ROUTE_FILE.search(file)
    if route:
        path = "/" + (route.group(1) or route.group(2) or "").rstrip("/")
        return [Endpoint(file, m.start(), m.group(1), path, body) for m, body in _slices(_HANDLER, code)]
    express = [Endpoint(file, m.start(), m.group(1).upper(), m.group(2), body) for m, body in _slices(_EXPRESS, code)]
    if express:
        return express
    whole = _WHOLE_FILE.search(file)
    if whole and re.search(r"export\s+default|module\.exports|export\s+(?:async\s+)?function", code):
        method = re.search(r"method\s*[!=]==?\s*[\"'](POST|PUT|PATCH|DELETE)", code)
        return [Endpoint(file, method.start() if method else 0, method.group(1) if method else "GET",
                         "/" + (whole.group(1) or whole.group(2)), code)]
    if re.match(r"\s*[\"']use server[\"']", code):
        return [Endpoint(file, m.start(), "ACTION", m.group(1) or m.group(2), body) for m, body in _slices(_ACTION, code)]
    return []


def check_endpoints(files: dict[str, str], add: Callable[..., None]) -> int:
    """Check every endpoint in `files` (relative path -> text). Returns how many were found."""
    code = {name: blank_comments(text, name.endswith(".py")) for name, text in files.items()}
    middleware = "\n".join(text for name, text in code.items() if re.search(r"(?:^|/)(?:middleware|proxy|hooks\.server)\.[jt]s$", name))
    guarded = bool(_AUTH.search(middleware))
    limited = bool(_RATE_LIMIT.search(middleware))
    count = 0

    for name, body in code.items():
        text = files[name]
        # app.use(requireAuth) or app.use(limiter) covers every route in the file.
        shared = "\n".join(re.findall(r"\b\w+\.use\([^\n]*", body))
        for e in find_endpoints(name, body):
            count += 1
            public = bool(_PUBLIC.search(e.path))
            has_auth = bool(_AUTH.search(e.code) or _AUTH.search(shared))
            note = "; middleware may already cover this" if guarded else ""

            if _ADMIN.search(e.path):
                if not has_auth:
                    add("admin-no-auth", name, text, e.offset, e.label + note, severity="medium" if guarded else "")
                elif not _ROLE.search(e.code) and not _ROLE.search(shared) and not _ROLE.search(middleware):
                    add("admin-no-role", name, text, e.offset, e.label)
            elif e.writes and not public and not has_auth:
                add("route-no-auth", name, text, e.offset, e.label + note, severity="low" if guarded else "")

            if has_auth and not public and (_PARAM.search(e.path) or _BODY_ID.search(e.code)) \
                    and _DB_BY_ID.search(e.code) and not _OWNER.search(e.code) and not _ROLE.search(e.code):
                add("no-owner-check", name, text, e.offset, e.label)
            if e.writes and _READS_BODY.search(e.code) and not _VALIDATES.search(e.code) and "webhook" not in e.path.lower():
                add("no-input-validation", name, text, e.offset, e.label)
            if e.method == "GET" and _WRITES_DB.search(e.code) and "callback" not in e.path.lower() \
                    and not re.search(r"cron", e.path, re.I):
                add("get-changes-data", name, text, e.offset, e.label)

            if not _SSRF_SAFE.search(e.code):
                ssrf = _SSRF_DIRECT.search(e.code)
                if not ssrf:
                    for assigned in _SSRF_ASSIGN.finditer(e.code):
                        var = assigned.group(1) or assigned.group(2) or assigned.group(3)
                        if var:
                            ssrf = re.search(
                                rf"\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?|"
                                rf"(?:requests|httpx)\.(?:get|post|put|patch|delete|head|request)|"
                                rf"urllib\.request\.urlopen)\(\s*{re.escape(var)}\b",
                                e.code[assigned.end():],
                            )
                            if ssrf:
                                add("ssrf", name, text, e.offset + assigned.end() + ssrf.start(), e.label)
                                ssrf = None
                                break
                if ssrf:
                    add("ssrf", name, text, e.offset + ssrf.start(), e.label)

            paid = _AI_CALL.search(e.code)
            sensitive = paid or (e.writes and (_SENDS.search(e.code) or _GUESSABLE.search(e.path)))
            if sensitive and "webhook" not in e.path.lower() and not limited \
                    and not _RATE_LIMIT.search(e.code) and not _RATE_LIMIT.search(shared):
                reason = "calls a paid AI service" if paid else "can be used for guessing or spam"
                add("no-rate-limit", name, text, e.offset, f"{e.label}: {reason}",
                    severity="high" if paid and not has_auth and not guarded else "")

        call = _TEXT_AI.search(body) or (re.search(r"\bmessages\.(?:create|stream)\(", body)
                                         if re.search("anthropic", body, re.I) else None)
        if call and not _TOKEN_CAP.search(body):
            add("ai-no-token-limit", name, text, call.start())
        upload = _UPLOAD.search(body)
        if upload:
            missing = [label for label, pattern in (("size limit", _UPLOAD_SIZE), ("file type check", _UPLOAD_TYPE))
                       if not pattern.search(body)]
            if missing:
                add("unsafe-upload", name, text, upload.start(), "not visible: " + " and ".join(missing))

    everything = "\n".join(code.values())
    for name, body in code.items():
        session = re.search(r"\b(?:session|cookieSession)\(\s*\{", body)
        if session and re.search(r"express-session|cookie-session", body) \
                and not re.search(r"csrf|csurf|sameSite", everything, re.I):
            add("csrf-off", name, files[name], session.start(), "cookie sessions without sameSite or a CSRF token")
    return count
