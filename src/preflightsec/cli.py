"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
import webbrowser
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from . import __version__
from .checklist import checklist
from .code import CodeScanner
from .http import FetchError
from .report import group, to_html, to_json, to_markdown, to_sarif, verdict
from .rules import RULES, SEVERITIES, ScanResult, severity_rank
from .web import WebScanner


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="preflightsec",
        description="Check your website and its source code for common security problems. "
                    "Only scan sites you own or have written permission to test.",
        epilog="Exit codes: 0 = nothing at or above --fail-on, 1 = problems found, 2 = the scan could not run.")
    p.add_argument("url", nargs="?", help="address of your running site, e.g. https://myapp.com or http://localhost:3000")
    p.add_argument("--code", metavar="FOLDER", help="also (or only) scan this project folder")
    p.add_argument("--active", action="store_true",
                   help="also test database access, APIs without login, XSS and redirects (your own site only)")
    p.add_argument("--i-own-this-site", action="store_true", help="confirm ownership for --active without being asked")
    p.add_argument("--max-pages", type=int, default=20, metavar="N", help="pages to visit (default: 20)")
    p.add_argument("--offline", action="store_true", help="do not look packages up at OSV.dev, npm and PyPI")
    p.add_argument("--ignore", action="append", default=[], metavar="RULE", help="skip a rule (repeatable; see --list-rules)")
    p.add_argument("-o", "--output", default="preflight-report.html", metavar="FILE",
                   help="report file; .html, .md, .json or .sarif (default: preflight-report.html)")
    p.add_argument("--open", action="store_true", help="open the report when finished")
    p.add_argument("--fail-on", choices=[*SEVERITIES, "never"], default="high",
                   help="exit with code 1 at this severity or worse (default: high)")
    p.add_argument("--list-rules", action="store_true", help="list everything the scanner looks for")
    p.add_argument("--version", action="version", version=__version__)
    return p


def _confirm_ownership(host: str) -> bool:
    print(f"\n--active sends test inputs to {host} and tries to read its data without logging in.\n"
          "Doing this to a site you do not own may be illegal.")
    try:
        return input(f"Type {host} to confirm you own it or have permission: ").strip().lower() == host.lower()
    except EOFError:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # old Windows consoles cannot print every character

    if args.list_rules:
        for rule_id, rule in RULES.items():
            print(f"{rule.severity:<9}{rule_id:<23}{rule.title}")
        return 0
    if not args.url and not args.code:
        parser.error("give a site address, --code FOLDER, or both")
    unknown = set(args.ignore) - set(RULES)
    if unknown:
        parser.error(f"unknown rule: {', '.join(sorted(unknown))} (see --list-rules)")
    if args.code and not Path(args.code).is_dir():
        parser.error(f"not a folder: {args.code}")
    output = Path(args.output)
    formats = {".html": to_html, ".md": to_markdown, ".json": to_json, ".sarif": to_sarif}
    if output.suffix.lower() not in formats:
        parser.error("the report file must end in .html, .md, .json or .sarif")

    url = args.url
    if url:
        url = url if "://" in url else f"https://{url}"
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            parser.error(f"not a website address: {args.url}")
        if args.active and not args.i_own_this_site and not _confirm_ownership(parts.hostname):
            print("Not confirmed, so nothing was scanned.", file=sys.stderr)
            return 2

    def log(message: str) -> None:
        print(f"  {message}...", file=sys.stderr)

    result = ScanResult()
    try:
        if url:
            print(f"Scanning {url}", file=sys.stderr)
            result.merge(WebScanner(url, active=args.active, max_pages=args.max_pages, log=log).run())
        if args.code:
            print(f"Scanning folder {args.code}", file=sys.stderr)
            result.merge(CodeScanner(args.code, offline=args.offline, log=log).run())
    except FetchError as exc:
        print(f"Could not scan the site. {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Stopped. No report was written.", file=sys.stderr)
        return 2

    if args.ignore:
        result.ignored = set(args.ignore)
        result.findings = [f for f in result.findings if f.rule_id not in args.ignore]
        result.not_checked.append("Rules turned off with --ignore: " + ", ".join(sorted(set(args.ignore))) + ".")

    target = " and ".join(t for t in (url, args.code and f"folder {Path(args.code).resolve().name}") if t)
    try:
        output.write_text(formats[output.suffix.lower()](result, target, datetime.now().strftime("%Y-%m-%d %H:%M")), "utf-8")
    except OSError as exc:
        print(f"Could not write the report: {exc}", file=sys.stderr)
        return 2

    groups = group(result)
    print(f"\n{verdict(groups)}\n")
    for g in groups:
        places = f" ({len(g.findings)} places)" if len(g.findings) > 1 else ""
        managed = f" [{g.managed_by} controls this]" if g.managed_by else ""
        print(f"  {g.first.severity.upper():<9} {g.first.title}{places}{managed}")
    print("\nSecurity checklist")
    for row in checklist(result):
        print(f"  {row.status:<18}{row.topic}")
    print(f"\nFull report: {output.resolve()}")
    if args.open:
        webbrowser.open(output.resolve().as_uri())
    if args.fail_on == "never":
        return 0
    return int(any(severity_rank(f.severity) <= severity_rank(args.fail_on) for f in result.findings))
