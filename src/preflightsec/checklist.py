"""The launch checklist: one line per topic, with an honest status for each.

A topic only says "Nothing found" if every scan that covers it actually ran.
Topics a scanner cannot settle alone say "Confirm yourself" and explain how.
"""

from __future__ import annotations

from dataclasses import dataclass

from .rules import ScanResult

# What must have run -> how to get it to run.
SCOPES = {
    "web": "scan the live site",
    "https": "scan the public https:// address",
    "active": "add --active on a site you own",
    "database": "add --active on a live site that uses Supabase or Firebase",
    "code": "add --code FOLDER",
    "git": "scan a folder with git history, with git installed",
    "db-rules": "include your Supabase SQL migrations or Firebase rules in the folder",
    "deps": "add --code for a project with a lock file, without --offline",
    "registry": "add --code for a project with a lock file, without --offline",
    "packages": "add --code for a project with a package.json",
}


@dataclass(frozen=True)
class Topic:
    name: str
    rules: tuple[str, ...]
    scopes: tuple[str, ...]
    manual: str = ""


@dataclass(frozen=True)
class Status:
    topic: str
    status: str
    note: str


TOPICS = [
    Topic("API keys hidden from visitors", ("secret-in-page", "public-env-secret", "service-role-client"), ("web", "code")),
    Topic("Environment variables", ("public-env-secret", "env-not-ignored"), ("code",)),
    Topic("Keys in code and git history", ("secret-in-code", "secret-in-git", "env-in-git"), ("code", "git")),
    Topic("Authentication", ("route-no-auth", "jwt-unverified", "weak-jwt-secret", "token-localstorage", "insecure-random"), ("code",),
          "Log out, then open each private page and call its API directly. Both should refuse."),
    Topic("Admin routes", ("admin-no-auth", "admin-no-role", "open-admin"), ("code", "active"),
          "Log in as a normal user and open every admin page. Each one should refuse."),
    Topic("User permissions", ("no-owner-check",), ("code",),
          "Create two accounts. Copy a link or ID from one and open it as the other. It should refuse."),
    Topic("API endpoints", ("route-no-auth", "open-api", "graphql-introspection", "webhook-unsigned"), ("code", "active")),
    Topic("User input checks", ("no-input-validation", "command-injection", "code-eval", "unsafe-deserialize", "open-redirect", "ssrf"), ("code", "active")),
    Topic("XSS protection", ("raw-html", "reflected-input"), ("code", "active")),
    Topic("SQL and NoSQL injection", ("sql-injection", "nosql-injection"), ("code",)),
    Topic("CSRF protection", ("csrf-off", "get-changes-data"), ("code",)),
    Topic("Database rules", ("rls-missing", "rls-open-policy", "firebase-open-rules", "storage-public"), ("db-rules",)),
    Topic("Database access", ("open-table", "open-firebase", "db-port-open"), ("code", "database")),
    Topic("Password storage", ("weak-password-hash", "plain-password", "password-get"), ("code", "web")),
    Topic("Rate limiting", ("no-rate-limit",), ("code",),
          "The scanner does not send floods of requests. Try a wrong password 20 times on your own site and check that it blocks you."),
    Topic("Spend cap", ("ai-no-token-limit",), ("code",),
          "Spending limits live in each provider's billing settings, which a scanner cannot see. Set a monthly limit and an alert"),
    Topic("File uploads", ("unsafe-upload", "storage-public"), ("code",)),
    Topic("CORS settings", ("cors-any", "cors-wildcard-code"), ("web", "code")),
    Topic("HTTPS", ("no-https", "no-https-redirect", "bad-certificate", "cert-expiring", "mixed-content", "insecure-form", "tls-off"), ("https",)),
    Topic("Security headers", ("no-csp", "weak-csp", "clickjacking", "no-nosniff", "no-hsts", "extra-headers"), ("web",)),
    Topic("Secure cookies", ("cookie-flags", "cookie-insecure-code"), ("web", "code")),
    Topic("Debug mode off", ("debug-on", "debug-error"), ("web", "code")),
    Topic("Production settings", ("prod-settings", "source-map", "version-leak"), ("web", "code")),
    Topic("Exposed files", ("exposed-file", "directory-listing"), ("web",)),
    Topic("Dependencies up to date", ("vulnerable-dependency", "outdated-dependency", "no-lockfile"), ("deps", "registry")),
    Topic("Unused packages", ("unused-dependency",), ("packages",)),
]


def checklist(result: ScanResult) -> list[Status]:
    rows = []
    for topic in TOPICS:
        findings = [f for f in result.findings if f.rule_id in topic.rules and f.severity != "info"]
        missing = [s for s in topic.scopes if s not in result.scopes]
        ignored = sorted(set(topic.rules) & result.ignored)
        todo = "; ".join(dict.fromkeys(SCOPES[s] for s in missing))
        if result.platform:  # most site builder customers have no source code
            todo = todo.replace(SCOPES["code"], f"{SCOPES['code']} if you wrote your own code for {result.platform}")
        manual = topic.manual
        if topic.name == "Spend cap":
            manual += (" for: " + ", ".join(sorted(result.providers)) if result.providers else "") + "."
        if findings:
            certain = any(f.rule.confidence != "review" for f in findings)
            status = "Problem found" if certain else "Review"
            note = "; ".join(dict.fromkeys(f.title for f in findings))
        elif len(missing) == len(topic.scopes):
            status, note = "Not checked", f"To check: {todo}."
        elif ignored:
            status, note = "Partly checked", "Turned off with --ignore: " + ", ".join(ignored) + "."
        elif manual:
            status, note = "Confirm yourself", "Nothing found automatically."
        elif missing:
            status, note = "Partly checked", f"Nothing found so far. For the rest: {todo}."
        else:
            status, note = "Nothing found", ""
        if manual:
            note = (note.rstrip(".") + ". " if note else "") + manual
        rows.append(Status(topic.name, status, note))
    return rows
