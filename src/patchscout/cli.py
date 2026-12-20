"""Command-line entry point: `patchscout <command>`."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional

from patchscout import __version__
from patchscout.config import HOME_DIR, load_config
from patchscout.http import Cache, HttpClient

log = logging.getLogger("patchscout")

EXAMPLE_CONFIG = os.path.join(os.path.dirname(__file__), "config.example.toml")


def _setup_logging(quiet: bool, verbose: bool) -> None:
    os.makedirs(HOME_DIR, exist_ok=True)
    handlers: List[logging.Handler] = [logging.FileHandler(os.path.join(HOME_DIR, "patchscout.log"), encoding="utf-8")]
    if not quiet and sys.stderr:            # pythonw has no stderr
        handlers.append(logging.StreamHandler(sys.stderr))
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=handlers,
    )


def deliver(summary: Dict[str, Any], cfg: Dict[str, Any], files: Dict[str, str], http: HttpClient) -> int:
    """Send to every enabled channel. Returns the number of failures."""
    from patchscout.report import has_findings

    n = cfg["notify"]
    if n["only_if_findings"] and not has_findings(summary):
        log.info("Nothing to report; skipping notifications (only_if_findings = true)")
        return 0
    failures = 0
    sent = False
    if n["teams"]["enabled"] or n["teams"]["webhook_url"]:
        from patchscout.notify import teams

        try:
            teams.send(summary, n["teams"]["webhook_url"], http)
            log.info("Sent summary to Microsoft Teams")
            sent = True
        except Exception as e:
            failures += 1
            log.error("Teams notification failed: %s", e)
    if n["email"]["enabled"]:
        from patchscout.notify import email

        try:
            attach = [p for k, p in files.items() if k in ("json", "csv") and os.path.exists(p)]
            email.send(summary, n["email"], attach, cfg["general"]["ca_bundle"])
            log.info("Sent summary email to %s", n["email"]["to"])
            sent = True
        except Exception as e:
            failures += 1
            log.error("Email notification failed: %s", e)
    if not sent and not failures:
        log.warning("--notify given but no channel is configured (see `patchscout init-config`)")
    return failures


def cmd_inventory(args, cfg) -> int:
    from patchscout.inventory import apply_excludes, collect

    inv = cfg["inventory"]
    gaps: list = []
    apps = apply_excludes(collect(inv["include_os_packages"], inv["include_system_apps"],
                                  inv.get("file_scan", True), gaps, inv.get("language_packages", True),
                                  inv.get("bundled_libraries", True), float(inv.get("bundled_time_budget", 120))),
                          inv["exclude"])
    if args.json:
        from dataclasses import asdict

        print(json.dumps([asdict(a) for a in apps], indent=2))
        if gaps:
            print(f"{len(gaps)} coverage gaps (run without --json to list them)", file=sys.stderr)
    else:
        libs = [a for a in apps if a.ecosystem and not a.bundled_in]
        inside = [a for a in apps if a.bundled_in]
        if not args.packages:
            apps = [a for a in apps if not a.ecosystem and not a.bundled_in]
        width = min(60, max((len(a.name) for a in apps), default=10))
        for a in apps:
            if a.bundled_in:
                where = f"  inside {a.bundled_in}: {a.identifier}"
            elif a.source == "windows-file":
                where = f"  {a.identifier}"
            else:
                where = f"  {a.location}" if a.ecosystem else ""
            print(f"{a.name[:width]:<{width}}  {a.version:<24}  {a.source}{where}")
        print(f"\n{len(apps)} applications/packages")
        if libs and not args.packages:
            per: Dict[str, int] = {}
            for a in libs:
                per[a.ecosystem] = per.get(a.ecosystem, 0) + 1
            print("Language packages: " + ", ".join(f"{n} {eco}" for eco, n in sorted(per.items()))
                  + " (list them with --packages)")
        if inside and not args.packages:
            names = sorted({("Electron" if a.name == "electron" else a.name) for a in inside})
            print(f"Libraries bundled inside apps: {len(inside)} ({', '.join(names)}; list them with --packages)")
        if gaps:
            print(f"\nCoverage gaps: {len(gaps)} programs not explained by any installer record")
            for g in gaps:
                label = " ".join(x for x in (g["product"], g["version"]) if x)
                print(f"  {g['path']}  {('(' + label + ')') if label else ''}  - {g['reason']}")
    return 0


def cmd_scan(args, cfg) -> int:
    from patchscout.report import headline, summarize, to_markdown, write_reports
    from patchscout.scanner import scan

    if args.max_apps is not None:
        cfg["sources"]["max_apps"] = args.max_apps
    if args.no_os_packages:
        cfg["inventory"]["include_os_packages"] = False
    http = HttpClient(Cache(cfg["general"]["cache_file"]), ca_bundle=cfg["general"]["ca_bundle"])
    result = scan(cfg, offline=args.offline, http=http)
    rep = cfg["report"]
    summary = summarize(result, rep["min_severity"], rep["top_n"])
    out_dir = args.out or cfg["general"]["output_dir"]
    files = write_reports(result, summary, out_dir, cfg["general"]["keep_reports"])
    log.info(headline(summary))
    for kind, path in files.items():
        log.info("  %-4s %s", kind, path)
    if args.print:
        print(to_markdown(summary))
    failures = deliver(summary, cfg, files, http) if args.notify else 0
    return 1 if failures else 0


def cmd_notify(args, cfg) -> int:
    from patchscout.report import summarize

    http = HttpClient(ca_bundle=cfg["general"]["ca_bundle"])
    if args.test:
        summary = _sample_summary()
        files: Dict[str, str] = {}
    else:
        with open(args.report, encoding="utf-8") as fh:
            data = json.load(fh)
        summary = data["summary"]
        base = args.report[: -len(".json")]
        files = {"json": args.report, "csv": base + "-inventory.csv"}
    cfg["notify"]["only_if_findings"] = False
    return 1 if deliver(summary, cfg, files, http) else 0


def _sample_summary() -> Dict[str, Any]:
    return {
        "host": "TEST-LAPTOP", "os": "Test OS 1.0", "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "apps_scanned": 3, "apps_with_vulns": 1, "unique_vulns": 2, "known_exploited": 1,
        "severity_counts": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0},
        "outdated_count": 1, "risky_apps_total": 1, "warnings": ["This is a test message from PatchScout."],
        "sources": ["test"], "min_severity": "LOW",
        "risky_apps": [{
            "name": "Example App", "version": "1.0.0", "source": "test", "latest": "2.0.0",
            "counts": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}, "total": 2,
            "worst": "CRITICAL", "known_exploited": True, "confidence": "catalog",
            "top_vulns": [{"id": "CVE-0000-0001", "severity": "CRITICAL", "score": 9.8,
                           "url": "https://nvd.nist.gov/", "kev": True}],
        }],
        "outdated_apps": [{"name": "Example App", "version": "1.0.0", "latest": "2.0.0",
                           "latest_source": "test", "url": "", "confidence": "catalog"}],
    }


def cmd_schedule(args, cfg) -> int:
    from patchscout import scheduler

    if args.action == "status":
        print(scheduler.status())
        return 0
    if args.action == "install":
        steps = scheduler.install(args.every_hours, cfg.get("_path"), args.dry_run)
    else:
        steps = scheduler.uninstall(args.dry_run)
    print("\n".join(steps))
    if args.dry_run:
        print("\n(dry run: nothing was changed)")
    return 0


def cmd_daemon(args, cfg) -> int:
    interval = args.every_hours * 3600
    log.info("PatchScout daemon: scanning every %g hours (Ctrl+C to stop)", args.every_hours)
    while True:
        try:
            ns = argparse.Namespace(offline=False, notify=True, out=None, print=False,
                                    max_apps=None, no_os_packages=False)
            cmd_scan(ns, load_config(args.config))
        except Exception:
            log.exception("Scan failed")
        time.sleep(interval)


def cmd_init_config(args, cfg) -> int:
    path = os.path.expanduser(args.path or os.path.join(HOME_DIR, "config.toml"))
    if os.path.exists(path) and not args.force:
        print(f"{path} already exists (use --force to overwrite)")
        return 1
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(EXAMPLE_CONFIG, encoding="utf-8") as src, open(path, "w", encoding="utf-8") as dst:
        dst.write(src.read())
    try:
        os.chmod(path, 0o600)      # may hold SMTP credentials
    except OSError:
        pass
    print(f"Wrote {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="patchscout", description="Inventory installed applications, find known vulnerabilities and newer releases, and send a summary to Teams or email.")
    p.add_argument("--version", action="version", version=f"patchscout {__version__}")
    p.add_argument("-c", "--config", help="TOML/JSON config file (default: ./patchscout.toml or ~/.patchscout/config.toml)")
    p.add_argument("-q", "--quiet", action="store_true", help="log to file only")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("inventory", help="list installed applications (no network)")
    s.add_argument("--json", action="store_true")
    s.add_argument("--packages", action="store_true", help="also list pip/npm packages and libraries bundled inside apps")
    s.set_defaults(func=cmd_inventory)

    s = sub.add_parser("scan", help="inventory + vulnerabilities + latest versions, write reports")
    s.add_argument("--offline", action="store_true", help="inventory only, no network lookups")
    s.add_argument("--notify", action="store_true", help="send the summary to the configured Teams/email")
    s.add_argument("--out", help="report directory (default: ~/.patchscout/reports)")
    s.add_argument("--print", action="store_true", help="also print the Markdown summary")
    s.add_argument("--max-apps", type=int, help="cap the number of apps looked up (quick trial runs)")
    s.add_argument("--no-os-packages", action="store_true", help="skip dpkg/rpm packages on Linux")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("notify", help="(re)send a saved report, or a test message")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("report", nargs="?", help="path to a patchscout-*.json report")
    g.add_argument("--test", action="store_true", help="send a sample message to check the setup")
    s.set_defaults(func=cmd_notify)

    s = sub.add_parser("schedule", help="run in the background via the OS scheduler")
    s.add_argument("action", choices=["install", "uninstall", "status"])
    s.add_argument("--every-hours", type=float, default=24)
    s.add_argument("--dry-run", action="store_true", help="show what would be done")
    s.set_defaults(func=cmd_schedule)

    s = sub.add_parser("daemon", help="stay running and scan on an interval (alternative to schedule)")
    s.add_argument("--every-hours", type=float, default=24)
    s.set_defaults(func=cmd_daemon)

    s = sub.add_parser("init-config", help="write an example config file")
    s.add_argument("path", nargs="?")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_init_config)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    _setup_logging(args.quiet, args.verbose)
    cfg = load_config(args.config)
    try:
        return args.func(args, cfg)
    except KeyboardInterrupt:
        return 130
