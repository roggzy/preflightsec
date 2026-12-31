"""Scan a project folder. Files are only read as text; project code is never run."""

from __future__ import annotations

import fnmatch
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Iterator
from urllib.parse import quote

from .endpoints import check_endpoints
from .git_history import scan_history
from .http import Client, FetchError
from .rules import ScanResult
from .secrets import find_secrets, mask

SKIP_DIRS = {"node_modules", ".git", ".next", ".nuxt", ".svelte-kit", ".vercel", ".netlify", "dist", "build", "out",
             "venv", ".venv", "env", "__pycache__", "vendor", "coverage", ".turbo", ".cache", "site-packages", "target"}
JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro"}
PY = {".py"}
TEXT = JS | PY | {".html", ".jinja", ".jinja2", ".j2", ".json", ".yml", ".yaml", ".toml", ".sql", ".rules", ".md", ".txt", ".sh", ".php", ".rb", ".erb",
                  ".go", ".java", ".cs", ".ini", ".cfg", ".conf", ".xml", ".pem", ".key", ".ipynb"}
LOCKFILES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"}
MAX_FILE = 1_500_000
MAX_REGISTRY_LOOKUPS = 200
MAX_LINE = 5_000  # longer lines mean minified or generated code
# Often listed in "dependencies" but used by a framework or build tool, never imported by name.
_INDIRECT = {"react", "react-dom", "next", "typescript", "sharp", "eslint", "prettier", "postcss", "autoprefixer",
             "tailwindcss", "prisma", "drizzle-kit", "vite", "critters", "encoding", "pg-native", "bufferutil",
             "utf-8-validate", "supabase", "vercel", "tslib", "server-only", "client-only", "pino-pretty"}
_PROVIDERS = {
    "OpenAI": r"\bopenai\b", "Anthropic": r"\banthropic\b", "Google AI": r"generative-?ai|@google/genai|google-genai",
    "Replicate": r"\breplicate\b", "Twilio": r"\btwilio\b", "Resend": r"\bresend\b", "SendGrid": r"sendgrid",
    "Supabase": r"supabase", "Firebase": r"firebase", "Vercel": r"@vercel/|vercel\.json", "AWS": r"aws-sdk|\bboto3\b",
}
IGNORE_MARK = "preflight-ignore"

_TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|fixtures|examples?|e2e)/|\.(?:test|spec)\.\w+$|(?:^|/)test_[^/]+\.py$")

# (rule, file types, pattern)
_LINE_RULES: list[tuple[str, set[str], re.Pattern[str]]] = [
    (rule, types, re.compile(pattern, flags))
    for rule, types, pattern, flags in [
        # `sql`...`` tagged templates are parameterised, so only plain strings passed to a query call count.
        ("sql-injection", JS, r"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|unsafe)\(\s*(?:`[^`]*\b(?:select|insert|update|delete)\b[^`]*\$\{|[\"'][^\"'\n]*\b(?:select|insert|update|delete)\b[^\n]*[\"']\s*\+)", re.I),
        ("sql-injection", PY, r"\.(?:execute|executemany|raw|text)\(\s*(?:f[\"']{1,3}[^\n]*\b(?:select|insert|update|delete)\b[^\n]*\{|[\"'][^\n]*\b(?:select|insert|update|delete)\b[^\n]*[\"']\s*(?:%\s*[\w(]|\+|\.format\())", re.I),
        ("sql-injection", {".go"}, r"\.(?:Query|QueryRow|Exec)(?:Context)?\(\s*(?:[^,\n]+,\s*)?(?:fmt\.Sprintf\(\s*[\"`][^\n]*\b(?:select|insert|update|delete)\b|[\"`][^\n]*\b(?:select|insert|update|delete)\b[^\"`\n]*[\"`]\s*\+)", re.I),
        ("command-injection", JS, r"\b(?:exec|execSync)\(\s*(?:`[^`]*\$\{|[\"'][^\"'\n]*[\"']\s*\+)", 0),
        ("command-injection", PY, r"\bos\.(?:system|popen)\(\s*(?:f[\"']|[^\"'\s)])|\bsubprocess\.\w+\([^\n]*shell\s*=\s*True", 0),
        ("code-eval", JS, r"(?<![\w.$])eval\(\s*[^)\s]|\bnew Function\(", 0),
        ("code-eval", PY, r"(?<![\w.])(?:eval|exec)\(\s*[^\"')\s]", 0),
        ("raw-html", JS | {".html"}, r"dangerouslySetInnerHTML|\bv-html\s*=|\{@html\s|\.(?:inner|outer)HTML\s*\+?=\s*(?![\"'][^\"'\n]*[\"']\s*;?\s*$)[^=\s]", re.M),
        ("raw-html", {".html", ".jinja", ".jinja2", ".j2"}, r"\{\{(?![^}\n]*\|\s*tojson\b)[^}\n]*\|\s*safe\b[^}\n]*\}\}", 0),
        ("raw-html", PY, r"\bmark_safe\(\s*[^\"')\s]", 0),
        ("raw-html", {".rb", ".erb"}, r"\.html_safe\b", 0),
        ("unsafe-deserialize", PY, r"\bpickle\.loads?\(|\byaml\.load\((?![^\n]*Safe)", 0),
        ("tls-off", JS, r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[\"'\]]*\s*=\s*[\"']?0", 0),
        ("tls-off", PY, r"\bverify\s*=\s*False", 0),
        ("weak-password-hash", JS, r"createHash\(\s*[\"'](?:md5|sha1|sha256)[\"']\s*\)[^\n;]*passw|\bbcrypt(?:js)?\.(?:hash(?:Sync)?\([^,\n]+,\s*|genSalt(?:Sync)?\(\s*)0?[1-9]\b", re.I),
        ("weak-password-hash", PY, r"hashlib\.(?:md5|sha1|sha256)\([^\n]*passw|\bbcrypt\.gensalt\(\s*(?:rounds\s*=\s*)?0?[1-9]\b", re.I),
        ("weak-password-hash", {".php"}, r"\b(?:md5|sha1)\(\s*[^\n)]*passw", re.I),
        ("jwt-unverified", JS, r"\bjwt\.decode\(|algorithms?\s*:\s*\[?\s*[\"']none[\"']", re.I),
        ("jwt-unverified", PY, r"verify_signature[\"']?\s*:\s*False", 0),
        ("weak-jwt-secret", JS, r"\bjwt\.(?:sign|verify)\([^\n]*,\s*[\"'][^\"'\n]+[\"']|(?:JWT|AUTH|SESSION)_?SECRET\s*(?:\|\||\?\?)\s*[\"'][^\"'\n]+[\"']", 0),
        ("weak-jwt-secret", PY, r"\b(?:SECRET_KEY|JWT_SECRET)\s*=\s*[\"'][^\"'\n]{4,}[\"']", 0),
        ("insecure-random", JS, r"(?:token|secret|password|otp|session|api_?key|reset|code)\w*\s*[:=][^\n;]*Math\.random\(", re.I),
        ("insecure-random", PY, r"(?:token|secret|password|otp|session|api_?key|reset)\w*\s*=[^\n]*\brandom\.(?:choice|choices|randint|random)\(", re.I),
        ("token-localstorage", JS, r"localStorage\.setItem\(\s*[\"'`][^\"'`]*(?:token|jwt|session)", re.I),
        ("nosql-injection", JS, r"\.(?:find|findOne|updateOne|updateMany|deleteOne|deleteMany|findOneAnd\w+)\(\s*(?:req|request)\.(?:body|query)\b|[\"']?\$where[\"']?\s*:", 0),
        ("plain-password", JS | PY, r"\b(?:user|row|account|found|existing|dbUser|record|admin)\w*\.password\s*[!=]==?\s*(?![\"'`]|null|undefined|None)\w|\bpassword\s*[!=]==?\s*(?:user|row|account|found|existing|dbUser|record|admin)\w*\.password\b", 0),
        ("cookie-insecure-code", JS, r"\bhttpOnly\s*:\s*false|\bsecure\s*:\s*false|document\.cookie\s*=[^\n]*(?:token|session|jwt)", 0),
        ("cookie-insecure-code", PY, r"\b(?:SESSION_COOKIE_(?:SECURE|HTTPONLY)|httponly)\s*=\s*False", 0),
        ("csrf-off", JS, r"\bcheckOrigin\s*:\s*false|\bcsrf\s*:\s*false|\bskipCSRFCheck\b|\bsameSite\s*:\s*[\"']none[\"']", re.I),
        ("csrf-off", PY, r"@csrf_exempt|WTF_CSRF_ENABLED\s*=\s*False|COOKIE_SAMESITE\s*=\s*[\"']None[\"']", 0),
        ("csrf-off", {".rb"}, r"\bskip_before_action\s+:verify_authenticity_token\b", 0),
        ("prod-settings", JS, r"\b(?:productionBrowserSourceMaps|ignoreBuildErrors)\s*:\s*true", 0),
        ("prod-settings", PY, r"\bALLOWED_HOSTS\s*=\s*\[\s*[\"']\*", 0),
        ("debug-on", PY, r"^\s*DEBUG\s*=\s*True\b|\.run\([^\n]*debug\s*=\s*True", re.M),
    ]
]

_PUBLIC_ENV = re.compile(
    r"\b((?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC|GATSBY)_\w*"
    r"(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|OPENAI|ANTHROPIC|DATABASE_URL|WEBHOOK)\w*)\s*=\s*[\"']?([^\s\"'#]+)")
_CLIENT_CODE = re.compile(r"\A\s*(?:/\*.*?\*/\s*|//[^\n]*\n\s*)*[\"']use client[\"']", re.S)


class CodeScanner:
    def __init__(self, root: str, *, offline: bool = False, client: Client | None = None,
                 log: Callable[[str], None] = lambda message: None) -> None:
        self.root = Path(root).resolve()
        self.offline = offline
        self.client = client or Client(timeout=20)
        self.log = log
        self.result = ScanResult()
        self.sql: list[tuple[str, str]] = []
        self.sources: dict[str, str] = {}  # JS and Python code, without tests
        self.mentions: list[str] = []  # everything that could mention a package name
        self.has_db_rules = False
        self.direct: dict[str, tuple[str, bool]] = {}  # package -> (package.json path, is a runtime dependency)

    def run(self) -> ScanResult:
        self.log("Source files")
        count = 0
        for path in self._files():
            relative = path.relative_to(self.root).as_posix()
            try:
                if path.stat().st_size > MAX_FILE:
                    self.result.not_checked.append(f"{relative} (file is too large)")
                    continue
                text = path.read_text("utf-8", "replace")
            except OSError as exc:
                self.result.not_checked.append(f"{relative} ({exc.strerror})")
                continue
            count += 1
            self._scan_file(relative, path, text)
        self._scan_sql()
        endpoints = check_endpoints(self.sources, self._add)
        everything = "\n".join(self.mentions)
        self.result.providers |= {name for name, pattern in _PROVIDERS.items() if re.search(pattern, everything)}
        self.result.scopes.add("code")
        if self.sql or self.has_db_rules:
            self.result.scopes.add("db-rules")
        self.result.checked.append(f"Source code: {count} files and {endpoints} API endpoint(s)")
        self.log("Dependencies")
        self._scan_dependencies()
        self.log("Git history")
        scan_history(self.root, self.result, _TEST_PATH)
        return self.result

    # ---- helpers -----------------------------------------------------------
    def _files(self) -> Iterator[Path]:
        for folder, dirs, names in os.walk(self.root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for name in sorted(names):
                path = Path(folder, name)
                if name in LOCKFILES or name.endswith((".min.js", ".map")) or path.is_symlink():
                    continue
                if path.suffix.lower() in TEXT or name.startswith(".env") or name.startswith("Dockerfile") or name == ".npmrc":
                    yield path

    def _add(self, rule: str, relative: str, text: str, offset: int, evidence: str | None = None, **kw: str) -> None:
        start = text.rfind("\n", 0, offset) + 1
        end = text.find("\n", offset)
        line = text[start:end if end != -1 else len(text)]
        previous = text[text.rfind("\n", 0, max(start - 1, 0)) + 1:start]
        if IGNORE_MARK in line or IGNORE_MARK in previous:
            return
        number = text.count("\n", 0, offset) + 1
        if evidence is None:
            evidence = mask(line[:2000]).strip()[:160]
        if not Path(relative).name.startswith(".env"):
            kw["context"] = self._snippet(text, start, number)
        self.result.add(rule, f"{relative}:{number}", evidence, **kw)

    @staticmethod
    def _snippet(text: str, start: int, number: int, before: int = 2, after: int = 5) -> str:
        """A few numbered lines around the problem, with an arrow at the line itself."""
        above = text[max(0, start - 2000):start].split("\n")[:-1][-before:] if start else []
        below = text[start:start + 4000].split("\n")[:after + 1]
        if text[max(0, start - 60_000):start].rfind("-----BEGIN") > text[max(0, start - 60_000):start].rfind("-----END") \
                or "-----BEGIN" in "\n".join(above + below):
            return ""  # part of a private key
        lines = mask("\n".join(above + below)).split("\n")
        first = number - len(above)
        return "\n".join(f"{'>' if first + i == number else ' '} {first + i:>4} | {line[:200]}" for i, line in enumerate(lines))

    def _is_ignored(self, relative: str) -> bool:
        """Good-enough .gitignore matching for .env files (last matching line wins)."""
        ignored = False
        parts = relative.split("/")
        for depth in range(len(parts)):
            try:
                lines = self.root.joinpath(*parts[:depth], ".gitignore").read_text("utf-8", "replace").splitlines()
            except OSError:
                continue
            local = "/".join(parts[depth:])
            for line in map(str.strip, lines):
                if not line or line.startswith("#"):
                    continue
                negate, pattern = line.startswith("!"), line.lstrip("!").removeprefix("**/")
                if pattern.lstrip("/").rstrip("/").count("/"):
                    hit = fnmatch.fnmatch(local, pattern.lstrip("/"))
                elif pattern.startswith("/"):
                    hit = fnmatch.fnmatch(local, pattern[1:])
                else:
                    hit = any(fnmatch.fnmatch(part, pattern.rstrip("/")) for part in local.split("/"))
                if hit:
                    ignored = not negate
        return ignored

    # ---- checks ------------------------------------------------------------
    def _scan_file(self, relative: str, path: Path, text: str) -> None:
        name, suffix = path.name, path.suffix.lower()
        is_test = bool(_TEST_PATH.search(relative))
        if name != "package.json" and suffix != ".md":
            self.mentions.append(text)

        if name.startswith(".env"):
            template = re.search(r"example|sample|template", name)
            for match in _PUBLIC_ENV.finditer(text):
                if not re.search(r"your|xxx|change|example", match.group(2), re.I):
                    self._add("public-env-secret", relative, text, match.start(), match.group(1))
            if not template:
                # Keys belong in a local .env, so the only question is whether git will pick it up.
                if not self._is_ignored(relative) and re.search(r"^\s*\w+\s*=\s*\S", text, re.M):
                    self.result.add("env-not-ignored", relative)
                return

        for secret in find_secrets(text):
            self._add("secret-in-code", relative, text, secret.offset, f"{secret.name}: {secret.redacted}",
                      severity="low" if is_test else secret.severity)
        if is_test:
            return
        if len(max(text.split("\n"), key=len)) > MAX_LINE:
            self.result.not_checked.append(f"Risky patterns in {relative} (looks minified or generated; it was checked for secrets).")
            return
        if suffix in JS | PY:
            self.sources[relative] = text

        for rule, types, pattern in _LINE_RULES:
            if suffix not in types:
                continue
            for match in pattern.finditer(text):
                line_start = text.rfind("\n", 0, match.start()) + 1
                line = text[line_start:match.end()]
                if line.lstrip().startswith(("//", "#", "*")):
                    continue
                if rule == "raw-html" and re.search(
                        r"sanitize|purify|JSON\.stringify", text[match.start():match.end() + 200], re.I):
                    continue
                nearby = text[max(0, match.start() - 200):match.end() + 200]
                if match.group().startswith("secure") and not re.search(r"cookie|sameSite|httpOnly|maxAge", nearby, re.I):
                    continue  # mail servers have a `secure` option too
                self._add(rule, relative, text, match.start())

        if suffix in JS:
            self._scan_js(relative, text)
        elif suffix in PY:
            if re.search(r"allow_origins\s*=\s*\[\s*[\"']\*[\"']", text) and re.search(r"allow_credentials\s*=\s*True", text):
                self._add("cors-wildcard-code", relative, text, text.index("allow_origins"))
        elif suffix == ".sql":
            self.sql.append((relative, text))
        if name.startswith("Dockerfile"):
            for match in re.finditer(r"^(?:CMD|ENTRYPOINT)\b[^\n]*(?:\bdev\b|--reload)|^ENV\s+NODE_ENV[= ]+development", text, re.M):
                self._add("prod-settings", relative, text, match.start())
        if re.fullmatch(r"(?:docker-)?compose[\w.-]*\.ya?ml", name):
            for match in re.finditer(r"^\s*-\s*[\"']?(?:0\.0\.0\.0:)?\d+:(?:5432|3306|27017|6379)\b", text, re.M):
                self._add("db-port-open", relative, text, match.end() - 1)
        if suffix == ".rules" or name == "database.rules.json":
            self.has_db_rules = True
            for match in re.finditer(r"allow\s+[\w,\s]+:\s*if\s+true|\"\.(?:read|write)\"\s*:\s*\"?true", text):
                self._add("firebase-open-rules", relative, text, match.start())

    def _scan_js(self, relative: str, text: str) -> None:
        client_side = bool(_CLIENT_CODE.match(text)) or relative.endswith((".vue", ".svelte"))
        match = re.search(r"service_?role", text, re.I)
        if match and client_side:
            self._add("service-role-client", relative, text, match.start())
        match = re.search(r"origin\s*:\s*(?:true|[\"']\*[\"'])", text)
        if match and re.search(r"credentials\s*:\s*true", text):
            self._add("cors-wildcard-code", relative, text, match.start())

        if "webhook" in relative.lower() or re.search(r"[\"'`][^\"'`]*webhook[^\"'`]*[\"'`]\s*,", text):
            event = re.search(r"checkout\.session\.completed|payment_intent\.succeeded|invoice\.paid", text)
            if event and not re.search(r"constructEvent|stripe-signature|verif", text, re.I):
                self._add("webhook-unsigned", relative, text, event.start())

    def _scan_sql(self) -> None:
        """RLS is often enabled in a later migration, so look at all SQL files together."""
        combined = "\n".join(text for _, text in self.sql)
        uses_supabase = (self.root / "supabase").is_dir() or "auth.uid()" in combined
        if not uses_supabase:
            return
        name = r"(?:\"?(\w+)\"?\.)?\"?(\w+)\"?"
        secured = {m.group(2).lower() for m in re.finditer(
            rf"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{name}\s+enable\s+row\s+level\s+security", combined, re.I)}
        dropped = {m.group(2).lower() for m in re.finditer(rf"drop\s+table\s+(?:if\s+exists\s+)?{name}", combined, re.I)}
        for relative, text in self.sql:
            for m in re.finditer(r"insert\s+into\s+storage\.buckets\b[^;]*\btrue\b", text, re.I):
                self._add("storage-public", relative, text, m.start(), " ".join(m.group().split())[:160])
            for m in re.finditer(rf"^\s*create\s+table\s+(?:if\s+not\s+exists\s+)?{name}", text, re.I | re.M):
                table = m.group(2).lower()
                if (m.group(1) or "public").lower() == "public" and table not in secured | dropped:
                    self._add("rls-missing", relative, text, m.start(2), f"table: {table}")
            for m in re.finditer(r"create\s+policy\b[^;]*?\b(?:using|with\s+check)\s*\(\s*true\s*\)", text, re.I):
                read_only = re.search(r"\bfor\s+select\b", m.group(), re.I)
                if re.search(r"\bto\s+service_role\b", m.group(), re.I):
                    continue
                self._add("rls-open-policy", relative, text, m.start(), " ".join(m.group().split())[:160],
                          severity="medium" if read_only else "high")

    # ---- dependencies ------------------------------------------------------
    def _packages(self) -> set[tuple[str, str, str]]:
        """(ecosystem, name, version) for each exactly pinned dependency."""
        found: set[tuple[str, str, str]] = set()
        for folder, dirs, names in os.walk(self.root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in names:
                if name not in LOCKFILES | {"requirements.txt", "package.json", "poetry.lock", "uv.lock", "composer.lock", "Pipfile.lock"}:
                    continue
                path = Path(folder, name)
                relative = path.relative_to(self.root).as_posix()
                try:
                    if name == "package.json":
                        self._read_manifest(relative, path.read_text("utf-8", "replace"))
                        # Workspaces keep a single lock file at the top.
                        if not (LOCKFILES & set(names)) and not any((self.root / l).exists() for l in LOCKFILES) \
                                and re.search(r'"(?:devD|d)ependencies"\s*:\s*\{\s*"', path.read_text("utf-8", "replace")):
                            self.result.add("no-lockfile", relative)
                        continue
                    if name == "bun.lockb":
                        self.result.not_checked.append(f"{relative} (binary lock file; run `bun install --save-text-lockfile`)")
                        continue
                    found |= parse_lock(name, path.read_text("utf-8", "replace"))
                except (OSError, ValueError, AttributeError) as exc:
                    self.result.not_checked.append(f"{relative} (could not be read: {exc})")
        return found

    def _read_manifest(self, relative: str, text: str) -> None:
        manifest = json.loads(text)
        self.mentions.append(json.dumps(manifest.get("scripts", {})))
        for section in ("devDependencies", "dependencies"):
            for name, wanted in manifest.get(section, {}).items():
                # Local and git packages are not in the npm registry, so never look those names up there.
                if re.match(r"[\^~>=<\s]*\d|latest|\*", str(wanted)):
                    self.direct[name] = (relative, section == "dependencies")
        self.result.scopes.add("packages")

    def _scan_unused(self) -> None:
        everything = "\n".join(self.mentions)
        for name, (manifest, runtime) in sorted(self.direct.items()):
            if runtime and name not in _INDIRECT and not name.startswith("@types/") \
                    and not re.search(rf"(?<![\w@/-]){re.escape(name)}(?![\w-])", everything):
                self.result.add("unused-dependency", manifest, name)

    def _scan_outdated(self, packages: list[tuple[str, str, str]]) -> None:
        installed: dict[tuple[str, str], str] = {}
        for ecosystem, name, version in packages:
            if ecosystem == "PyPI" or name in self.direct:
                key = (ecosystem, name)
                installed[key] = max(installed.get(key, version), version, key=_version_key)
        wanted = sorted(installed)[:MAX_REGISTRY_LOOKUPS]

        def latest(key: tuple[str, str]) -> str | None:
            ecosystem, name = key
            url = (f"https://registry.npmjs.org/{quote(name, safe='@')}/latest" if ecosystem == "npm"
                   else f"https://pypi.org/pypi/{quote(name, safe='')}/json")
            try:
                response = self.client.fetch(url)
                data = json.loads(response.text) if response.status == 200 else {}
                return data["version"] if ecosystem == "npm" else data["info"]["version"]
            except (FetchError, ValueError, KeyError):
                return None

        with ThreadPoolExecutor(8) as pool:
            answers = list(pool.map(latest, wanted))
        for key, newest in zip(wanted, answers):
            if newest and _version_key(newest)[:1] > _version_key(installed[key])[:1]:
                self.result.add("outdated-dependency", f"{key[1]}@{installed[key]}", f"latest is {newest}")
        failed = [name for (_, name), answer in zip(wanted, answers) if not answer]
        skipped = len(installed) - len(wanted)
        if failed or skipped:
            self.result.not_checked.append(
                f"Latest version of {len(failed) + skipped} package(s)" + (f", including {', '.join(failed[:5])}" if failed else "") + ".")
        if len(failed) < len(wanted):
            self.result.scopes.add("registry")
            self.result.checked.append(f"Latest versions: {len(wanted) - len(failed)} direct dependencies")

    def _scan_dependencies(self) -> None:
        packages = sorted(self._packages())
        self._scan_unused()
        if not packages:
            self.result.not_checked.append("Known vulnerabilities in dependencies (no pinned versions found).")
            return
        if self.offline:
            self.result.not_checked.append("Known vulnerabilities and newer versions of dependencies (--offline).")
            return
        self._scan_outdated(packages)
        try:
            affected: dict[tuple[str, str, str], list[str]] = {}
            for start in range(0, len(packages), 500):
                chunk = packages[start:start + 500]
                query = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]}
                answer = self._osv("querybatch", query)
                for package, item in zip(chunk, answer["results"]):
                    if item.get("vulns"):
                        affected[package] = [v["id"] for v in item["vulns"]]
            with ThreadPoolExecutor(6) as pool:
                details = list(pool.map(lambda p: self._osv(
                    "query", {"package": {"ecosystem": p[0], "name": p[1]}, "version": p[2]}), affected))
            for ((_, name, version), ids), detail in zip(affected.items(), details):
                self._report_package(name, version, ids, detail.get("vulns", []))
        except (FetchError, ValueError, KeyError) as exc:
            self.result.not_checked.append(f"Some or all dependencies (the OSV.dev lookup failed: {exc})")
            return
        self.result.scopes.add("deps")
        self.result.checked.append(f"Dependencies: {len(packages)} package versions against OSV.dev")

    def _osv(self, method: str, body: dict) -> dict:
        response = self.client.fetch(f"https://api.osv.dev/v1/{method}", {"Content-Type": "application/json"},
                                     json.dumps(body).encode())
        if response.status != 200:
            raise FetchError(f"HTTP {response.status}")
        return json.loads(response.text)

    def _report_package(self, name: str, version: str, ids: list[str], vulns: list[dict]) -> None:
        levels = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
        order = ["critical", "high", "medium", "low"]
        found = [levels.get(str((v.get("database_specific") or {}).get("severity", "")).upper(), "medium") for v in vulns]
        if any(i.startswith("MAL-") for i in ids):
            found.append("critical")
        fixed = sorted({event["fixed"] for v in vulns for a in v.get("affected", [])
                        if a.get("package", {}).get("name") == name
                        for r in a.get("ranges", []) if r.get("type") != "GIT"
                        for event in r.get("events", []) if "fixed" in event}, key=_version_key)
        newer = [f for f in fixed if _version_key(f) > _version_key(version)]
        summary = f"{len(ids)} known issue(s): {', '.join(ids[:4])}{'…' if len(ids) > 4 else ''}"
        if newer:
            summary += f"; fixed versions include {newer[-1]}"
        self.result.add("vulnerable-dependency", f"{name}@{version}", summary, severity=min(found or ["medium"], key=order.index))


def _version_key(version: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", version.split("-")[0])]


def parse_lock(name: str, text: str) -> set[tuple[str, str, str]]:
    """Read a lock file into (ecosystem, name, version) entries."""
    if name == "package-lock.json":
        data = json.loads(text)
        found = {("npm", item.get("name") or path.rsplit("node_modules/", 1)[1], item["version"])
                 for path, item in data.get("packages", {}).items()
                 if "node_modules/" in path and item.get("version") and not item.get("link")}
        return found or {("npm", n, d["version"]) for n, d in data.get("dependencies", {}).items() if d.get("version")}
    if name == "pnpm-lock.yaml":
        return {("npm", m[0], m[1]) for m in re.findall(
            r"^  ['\"]?/?((?:@[\w.-]+/)?[\w.-]+)[@/](\d+\.\d+\.\d+[\w.-]*)", text, re.M)}
    if name == "yarn.lock":
        return {("npm", m[0], m[1]) for m in re.findall(
            r"^\"?((?:@[\w.-]+/)?[\w.-]+)@[^\n]*:\n\s+version:?\s+\"?([^\s\"]+)", text, re.M)}
    if name == "bun.lock":
        return {("npm", m[0], m[1]) for m in re.findall(
            r"\[\"((?:@[\w.-]+/)?[\w.-]+)@(\d+\.\d+\.\d+[\w.-]*)\"", text)}
    if name in ("poetry.lock", "uv.lock"):
        return {("PyPI", m[0], m[1]) for m in re.findall(
            r"^\[\[package\]\]\nname = \"([^\"]+)\"\nversion = \"([^\"]+)\"", text, re.M)}
    if name == "composer.lock":
        data = json.loads(text)
        found: set[tuple[str, str, str]] = set()
        for section in ("packages", "packages-dev"):
            entries = data.get(section)
            if not isinstance(entries, list):
                continue
            for item in entries:
                if not isinstance(item, dict):
                    continue
                pkg = item.get("name")
                version = item.get("version")
                if not isinstance(pkg, str) or not isinstance(version, str):
                    continue
                version = version.lstrip("vV").strip()
                if pkg and version and version[0].isdigit():
                    found.add(("Packagist", pkg, version))
        return found
    if name == "Pipfile.lock":
        data = json.loads(text)
        found = set()
        for section in ("default", "develop"):
            entries = data.get(section)
            if not isinstance(entries, dict):
                continue
            for pkg, item in entries.items():
                if not isinstance(item, dict):
                    continue
                version = item.get("version")
                if isinstance(version, str) and version.startswith("=="):
                    pinned = version[2:].strip()
                    if pinned:
                        found.add(("PyPI", pkg, pinned))
        return found
    return {("PyPI", m[0], m[1]) for m in re.findall(r"^\s*([\w.-]+)(?:\[[^\]]*\])?\s*==\s*([\w.]+)", text, re.M)}
