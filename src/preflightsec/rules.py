"""Finding model and the catalog of everything the scanner can report.

Each rule explains itself in plain language: `why` is the impact, `fix` is what
to do. Keep both understandable to someone who has never done security work.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ["critical", "high", "medium", "low", "info"]


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass(frozen=True)
class Rule:
    title: str
    severity: str
    why: str
    fix: str
    # "confirmed": the scanner observed the problem itself.
    # "likely": strong signal, small chance of a false alarm.
    # "review": a pattern that is often, but not always, a problem.
    confidence: str = "confirmed"


@dataclass
class Finding:
    rule_id: str
    location: str
    evidence: str = ""
    severity: str = ""
    title: str = ""
    fix: str = ""
    context: str = ""  # nearby source lines, with secrets already masked
    managed_by: str = ""  # site builder that controls this, see platforms.py

    def __post_init__(self) -> None:
        rule = RULES[self.rule_id]
        self.severity = self.severity or rule.severity
        self.title = self.title or rule.title
        self.fix = self.fix or rule.fix

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    checked: list[str] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)
    scopes: set[str] = field(default_factory=set)  # which kinds of scan really ran, see checklist.SCOPES
    providers: set[str] = field(default_factory=set)  # paid services the project uses
    ignored: set[str] = field(default_factory=set)
    platform: str = ""  # hosted site builder, such as Wix

    def add(self, rule_id: str, location: str, evidence: str = "", **kw: str) -> None:
        finding = Finding(rule_id, location, evidence, **kw)
        if finding not in self.findings:
            self.findings.append(finding)

    def merge(self, other: "ScanResult") -> None:
        self.findings += [f for f in other.findings if f not in self.findings]
        self.checked += other.checked
        self.not_checked += other.not_checked
        self.scopes |= other.scopes
        self.providers |= other.providers
        self.platform = self.platform or other.platform


_ROTATE = (
    "Treat it as stolen: revoke this key in the provider's dashboard and create a new one. "
    "Then keep the new one in a server-side environment variable only. "
    "Deleting it from the code is not enough, because copies already exist."
)

RULES: dict[str, Rule] = {
    # ---- Secrets -----------------------------------------------------------
    "secret-in-page": Rule(
        "Secret key visible to every visitor", "critical",
        "This key is in the page or JavaScript your site sends to browsers. Anyone can open "
        "dev tools, copy it, and use your account: run up bills, or read and delete data.",
        _ROTATE + " Calls that need it must go through your own backend route.", "likely"),
    "secret-in-code": Rule(
        "Secret key written in source code", "high",
        "Anyone who can see the repository gets the key. Bots scan public GitHub repos "
        "for keys and use them within minutes.",
        _ROTATE, "likely"),
    "public-env-secret": Rule(
        "Secret stored in a browser-exposed environment variable", "critical",
        "Variables starting with NEXT_PUBLIC_, VITE_, REACT_APP_ and similar are copied into the "
        "JavaScript sent to every visitor, so this value is public.",
        "Rename the variable without the public prefix, read it only in server code, and rotate the key.",
        "likely"),
    "env-not-ignored": Rule(
        ".env file is not covered by .gitignore", "high",
        "The next `git add .` can upload all your secrets to GitHub.",
        "Add `.env*` (and `!.env.example`) to .gitignore. If it was ever committed, rotate every key in it."),
    "service-role-client": Rule(
        "Supabase admin key used in browser code", "critical",
        "The service_role key skips every Row Level Security rule. In browser code it gives each "
        "visitor full read, write and delete access to your database.",
        "Use the anon/publishable key in the browser. Keep service_role in server code and rotate it now.",
        "likely"),

    # ---- Live site: exposure ----------------------------------------------
    "exposed-file": Rule(
        "Private file can be downloaded", "critical",
        "Attackers' bots constantly request these well-known paths. This one returned real content.",
        "Remove the file from the deployed/public folder and block the path. Rotate any secret it contains."),
    "source-map": Rule(
        "JavaScript source maps are public", "low",
        "Source maps let anyone read your original source code, including comments and file names. "
        "This is not a hole on its own, but it makes finding one easier.",
        "Turn off production source maps in your build tool, or upload them only to your error tracker."),
    "directory-listing": Rule(
        "Folder contents are listed publicly", "medium",
        "Visitors can browse every file in the folder, including ones you never linked to.",
        "Disable directory listing (autoindex) in your server or storage bucket settings."),
    "debug-error": Rule(
        "Error pages reveal internal details", "medium",
        "Stack traces show attackers your framework, file paths and sometimes settings or queries.",
        "Turn off debug mode in production and show a generic error page."),
    "version-leak": Rule(
        "Server advertises its software version", "low",
        "Exact versions let attackers look up known exploits quickly.",
        "Remove or shorten the Server / X-Powered-By headers."),

    # ---- Live site: transport and headers ---------------------------------
    "no-https": Rule(
        "Site is not served over HTTPS", "high",
        "Anyone on the same network can read or change traffic, including passwords and login cookies.",
        "Enable HTTPS (free on Vercel, Netlify and Cloudflare, or via Let's Encrypt)."),
    "no-https-redirect": Rule(
        "HTTP version does not redirect to HTTPS", "medium",
        "Visitors who type the address or follow an old link stay on an unencrypted connection.",
        "Redirect every http:// request to https:// with a 301 or 308."),
    "bad-certificate": Rule(
        "HTTPS certificate is not valid", "high",
        "Browsers show a security warning, and visitors cannot tell your site from an impostor.",
        "Renew the certificate or fix the hostname and chain. If the message mentions a local issuer, "
        "check that this computer's root certificates are up to date first."),
    "cert-expiring": Rule(
        "HTTPS certificate expires soon", "medium",
        "When it expires, browsers will block visitors with a warning page.",
        "Renew it and make sure automatic renewal is working."),
    "no-hsts": Rule(
        "HSTS header is missing", "low",
        "Without it, a first visit can be downgraded to unencrypted HTTP by an attacker on the network.",
        "Send `Strict-Transport-Security: max-age=31536000` once all pages work on HTTPS."),
    "no-csp": Rule(
        "No Content Security Policy", "medium",
        "A CSP is the safety net that stops injected scripts from running if an XSS bug slips through.",
        "Add a Content-Security-Policy header. Start in Report-Only mode with "
        "`default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`."),
    "weak-csp": Rule(
        "Content Security Policy allows unsafe scripts", "low",
        "'unsafe-eval', or 'unsafe-inline' without nonces, or a wildcard source removes most of the protection.",
        "Use nonces or hashes for inline scripts and list exact script hosts."),
    "clickjacking": Rule(
        "Site can be embedded in other sites", "medium",
        "An attacker can load your site in an invisible frame and trick logged-in users into clicking things.",
        "Send `Content-Security-Policy: frame-ancestors 'self'` or `X-Frame-Options: SAMEORIGIN`."),
    "no-nosniff": Rule(
        "X-Content-Type-Options header is missing", "low",
        "Browsers may treat uploaded or text files as scripts.",
        "Send `X-Content-Type-Options: nosniff`."),
    "cookie-flags": Rule(
        "Cookie is missing security flags", "low",
        "Secure keeps cookies off plain HTTP, HttpOnly hides them from injected scripts, and SameSite "
        "limits cross-site request forgery.",
        "Set `Secure; HttpOnly; SameSite=Lax` on login cookies. Cookies your own JavaScript reads "
        "cannot be HttpOnly."),
    "cors-any": Rule(
        "Any website can read responses as your logged-in user", "high",
        "The server repeats back whatever Origin it is sent and allows credentials, so a malicious page "
        "can read a logged-in visitor's data.",
        "Compare Origin against an exact allow-list of your own domains before returning CORS headers."),
    "mixed-content": Rule(
        "HTTPS page loads scripts over plain HTTP", "medium",
        "Someone on the network can replace the script. Modern browsers block it, which also breaks the page.",
        "Change the URL to https://."),
    "insecure-form": Rule(
        "Form sends data over plain HTTP", "high",
        "Everything typed in the form can be read on the network.",
        "Change the form's action to an https:// URL."),
    "password-get": Rule(
        "Password form puts the password in the URL", "high",
        "GET forms put fields in the address, which is saved in browser history and server logs.",
        "Set method=\"post\" on the form, or make sure JavaScript always handles the submit.", "likely"),

    # ---- Live site: active checks -----------------------------------------
    "open-table": Rule(
        "Database table is readable without logging in", "high",
        "Using only the public key from your site, the scanner read a row. Anyone can download "
        "the whole table.",
        "Enable Row Level Security on the table and add a policy limiting rows to their owner, such as "
        "`using ((select auth.uid()) = user_id)`. If the table is meant to be public, you can ignore this."),
    "open-firebase": Rule(
        "Firebase database is readable without logging in", "critical",
        "The database root answered an anonymous request, so anyone can download everything.",
        "Change the database rules to deny by default and allow each path only for signed-in owners."),
    "open-api": Rule(
        "API returns personal-looking data without logging in", "high",
        "The scanner called this endpoint with no account and the reply had fields that look private.",
        "Check the session on the server at the start of the endpoint, then return only that user's data.",
        "likely"),
    "graphql-introspection": Rule(
        "GraphQL describes its full schema to anyone", "low",
        "Attackers get a complete map of your queries and mutations.",
        "Disable introspection in production and check permissions in every resolver."),
    "reflected-input": Rule(
        "Page repeats URL input without escaping it (XSS)", "high",
        "A crafted link can run an attacker's JavaScript in your visitor's session.",
        "Escape the value on output. Do not insert it with innerHTML or string-built HTML.", "likely"),
    "open-redirect": Rule(
        "Link can send visitors to any website", "medium",
        "Attackers use links that start with your trusted domain for phishing, or to steal login tokens.",
        "Only allow relative paths starting with a single `/`, or an allow-list of hosts."),

    # ---- Source code -------------------------------------------------------
    "sql-injection": Rule(
        "Database query built by joining strings", "high",
        "If any part comes from a user, they can rewrite the query to read or delete the whole database.",
        "Use query parameters (`$1`, `?`, `%s` with a separate values argument) or your ORM's safe methods.",
        "review"),
    "command-injection": Rule(
        "System command built from variables", "high",
        "If any part comes from a user, they can run their own commands on your server.",
        "Use execFile/spawn (or subprocess with a list and no shell=True) and validate the arguments.", "review"),
    "code-eval": Rule(
        "Code is run from a string (eval)", "medium",
        "If the string includes user input, the user controls your program.",
        "Replace it with JSON.parse, a lookup table, or a proper parser.", "review"),
    "raw-html": Rule(
        "HTML inserted without escaping", "medium",
        "If the content comes from users or an AI model, it can carry scripts that run for other visitors.",
        "Render it as text, or clean it with DOMPurify first.", "review"),
    "unsafe-deserialize": Rule(
        "Unsafe data loading", "high",
        "Loading untrusted data with pickle or yaml.load can run code hidden in the data.",
        "Use JSON or yaml.safe_load.", "review"),
    "tls-off": Rule(
        "Certificate checking is turned off", "high",
        "The connection can be intercepted without any error being shown.",
        "Remove the setting. If a certificate fails, fix or trust that specific certificate.", "likely"),
    "weak-password-hash": Rule(
        "Passwords hashed with a fast algorithm", "high",
        "MD5, SHA-1 and SHA-256 are so fast that leaked passwords can be guessed in bulk.",
        "Use argon2id, scrypt or bcrypt, or let an auth provider handle passwords.", "review"),
    "jwt-unverified": Rule(
        "Login token may be accepted without checking its signature", "high",
        "Without verification, anyone can write a token that says they are an admin.",
        "Use the library's verify function with a fixed algorithm and your secret.", "review"),
    "weak-jwt-secret": Rule(
        "Token signing secret is written in the code", "high",
        "Anyone who reads the code can create valid logins for any user.",
        "Generate a long random value and load it from an environment variable, with no fallback.", "likely"),
    "insecure-random": Rule(
        "Predictable random numbers used for a secret", "medium",
        "Math.random and Python's random can be predicted, so tokens made from them can be guessed.",
        "Use crypto.randomUUID / crypto.randomBytes, or Python's secrets module.", "review"),
    "token-localstorage": Rule(
        "Login token kept in localStorage", "low",
        "Any injected script can read localStorage and take over the session.",
        "Prefer an HttpOnly, Secure, SameSite cookie.", "review"),
    "cors-wildcard-code": Rule(
        "CORS allows every website together with credentials", "high",
        "Other websites may be able to act as, or read data from, your logged-in users.",
        "List your own domains explicitly.", "review"),
    "debug-on": Rule(
        "Debug mode is enabled in code", "medium",
        "Debug pages reveal settings and source, and some let visitors run code.",
        "Read the setting from an environment variable and default to off.", "review"),
    "route-no-auth": Rule(
        "API route changes data with no visible login check", "medium",
        "Hiding a button is not protection: anyone can call the route directly.",
        "Check the session and the user's permission at the top of the route. If it is meant to be public "
        "or middleware protects it, ignore this and add rate limiting.", "review"),
    "webhook-unsigned": Rule(
        "Payment webhook does not verify the sender", "high",
        "Anyone can send a fake 'payment succeeded' message and get your product free.",
        "Verify the signature with the raw request body, for example `stripe.webhooks.constructEvent`.", "likely"),
    "rls-missing": Rule(
        "Supabase table created without Row Level Security", "critical",
        "Tables in the public schema are reachable with the key in your website. Without RLS, any "
        "visitor may be able to read, change or delete every row.",
        "Add `alter table <name> enable row level security;` and a policy for each action you need.", "likely"),
    "rls-open-policy": Rule(
        "Database policy allows everyone", "high",
        "`true` means the rule applies to all rows for all matching users, so the table is effectively open.",
        "Compare the row's owner with the user: `(select auth.uid()) = user_id`. "
        "For reads of data that is meant to be public, this is fine.", "review"),
    "firebase-open-rules": Rule(
        "Firebase rules allow everyone", "critical",
        "Anyone on the internet can read or change this data.",
        "Require `request.auth.uid` to match the document owner.", "likely"),
    "vulnerable-dependency": Rule(
        "Dependency with known vulnerabilities", "medium",
        "Attack details for this version are already public.",
        "Update the package to a fixed version, then run your tests."),
    "no-lockfile": Rule(
        "No dependency lock file", "low",
        "Each install can pull different versions, including a freshly hijacked one. "
        "It also means exact versions could not be checked for known vulnerabilities.",
        "Commit package-lock.json, pnpm-lock.yaml or yarn.lock."),
    "outdated-dependency": Rule(
        "Dependency is one or more major versions behind", "low",
        "Old major versions often stop getting security fixes.",
        "Read the package's upgrade notes, update one package at a time, and run your tests."),
    "unused-dependency": Rule(
        "Package looks unused", "low",
        "Every installed package is code you have to trust and keep updated.",
        "If nothing needs it, run `npm uninstall <name>`, then build and test. Some packages are only "
        "used indirectly by other tools, so check first.", "review"),

    # ---- Git ---------------------------------------------------------------
    "secret-in-git": Rule(
        "Secret key in git history", "high",
        "Deleting a key from the code does not remove it from old commits. Anyone with access to the "
        "repository can still find it.",
        _ROTATE + " Once the key is revoked, rewriting git history is optional.", "likely"),
    "env-in-git": Rule(
        ".env file was committed to git", "high",
        "Its contents stay in the repository's history even if the file is gone or ignored now.",
        "Change every secret it ever held, run `git rm --cached` on it, and add `.env*` to .gitignore.",
        "likely"),

    # ---- Endpoints and app logic -------------------------------------------
    "admin-no-auth": Rule(
        "Admin route with no visible login check", "high",
        "Attackers always try admin addresses. If nothing checks the visitor, anyone can use this.",
        "At the top of the route, on the server, require a logged-in user who has the admin role.", "review"),
    "admin-no-role": Rule(
        "Admin route checks login but not the admin role", "high",
        "Any ordinary user who signs up may be able to use admin features.",
        "After checking the session, check the user's role from your database, not from anything the browser sends.",
        "review"),
    "open-admin": Rule(
        "Admin area opens without logging in", "high",
        "The scanner opened this admin address with no account.",
        "Check the session and admin role on the server before returning the page or data.", "likely"),
    "no-owner-check": Rule(
        "Route may let users open each other's data", "high",
        "It looks a record up by ID, but no check that the record belongs to the user is visible. "
        "Changing the ID in the address could show someone else's data.",
        "Include the logged-in user's ID in the query, such as `where: { id, userId: session.user.id }`. "
        "If database rules (RLS) already enforce this, you can ignore it.", "review"),
    "no-input-validation": Rule(
        "Route uses request data without checking it", "medium",
        "Attackers can send unexpected fields, types or huge values, for example setting their own role.",
        "Check the body against a schema (zod, valibot, pydantic) and use only the fields you expect.", "review"),
    "nosql-injection": Rule(
        "Database query takes the request object directly", "high",
        "Sending an object like `{\"$ne\": null}` instead of text can bypass a password check or return every record.",
        "Pick each field by name and check that it is a string before using it in a query.", "review"),
    "ssrf": Rule(
        "Route fetches a user-supplied URL", "high",
        "Attackers can point your server at internal services, localhost, or cloud metadata addresses "
        "(such as 169.254.169.254) and read private responses.",
        "Only fetch from a fixed allow-list of trusted hosts (comparing the parsed URL's hostname), "
        "and block private or loopback IP addresses.", "review"),
    "no-rate-limit": Rule(
        "Sensitive route has no visible rate limit", "medium",
        "Bots can guess passwords, send spam, or run up your AI and email bills.",
        "Limit requests per user and per IP address, for example with @upstash/ratelimit, "
        "express-rate-limit, slowapi, or your host's firewall rules.", "review"),
    "ai-no-token-limit": Rule(
        "AI call has no maximum output length", "low",
        "Without a cap, one request can cost far more than you expect.",
        "Set the maximum output tokens on each call, limit the input length, and set a monthly limit with the provider.",
        "review"),
    "unsafe-upload": Rule(
        "File upload without visible limits", "medium",
        "People could fill your storage, or upload web pages and scripts that then run from your domain.",
        "On the server, limit the size, allow only the file types you need, and generate the file name yourself. "
        "Serve uploads from separate storage.", "review"),
    "storage-public": Rule(
        "Storage bucket is public", "medium",
        "Anyone with a file's address can open it, with no login.",
        "Fine for things like logos. For users' files, make the bucket private and create signed URLs.", "review"),
    "csrf-off": Rule(
        "Protection against cross-site requests is off or missing", "medium",
        "Another website could make a logged-in visitor's browser submit actions on your site.",
        "Use SameSite=Lax cookies and turn your framework's CSRF or origin check on.", "review"),
    "get-changes-data": Rule(
        "Opening a link changes data", "medium",
        "GET requests are triggered by links, images and crawlers, and SameSite=Lax cookies do not block them.",
        "Use POST, PUT, PATCH or DELETE for anything that changes data.", "review"),
    "plain-password": Rule(
        "Password compared as plain text", "high",
        "This suggests passwords are stored unprotected, so one database leak exposes every account.",
        "Store argon2id, scrypt or bcrypt hashes and compare with the library's verify function.", "review"),
    "cookie-insecure-code": Rule(
        "Cookie protection turned off in code", "medium",
        "Injected scripts or people on the same network could steal the login cookie.",
        "Set httpOnly and secure to true for login cookies, and set them from the server.", "review"),
    "prod-settings": Rule(
        "Setting is not suited to production", "medium",
        "Development settings expose internals, accept requests they should not, or hide build errors.",
        "Use a production build and production values, and keep development settings in a separate config.", "review"),
    "db-port-open": Rule(
        "Database port is published", "medium",
        "On a server, this can make the database reachable from the whole internet.",
        "Remove the port mapping, or bind it locally, such as `127.0.0.1:5432:5432`.", "review"),
    "extra-headers": Rule(
        "Optional security headers are missing", "info",
        "These limit what addresses and browser features are shared. Browsers already have safe defaults for most of it.",
        "Send `Referrer-Policy: strict-origin-when-cross-origin` and a `Permissions-Policy` that turns off "
        "features you do not use, such as `camera=(), microphone=(), geolocation=()`."),
}
