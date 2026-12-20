"""Configuration: built-in defaults <- optional TOML/JSON file <- env vars.

Secrets (webhook URL, SMTP password, NVD key) should come from environment
variables, never from a file committed to a repository.
"""

from __future__ import annotations

import copy
import json
import os
from typing import Any, Dict, Optional

HOME_DIR = os.path.join(os.path.expanduser("~"), ".patchscout")

DEFAULTS: Dict[str, Any] = {
    "general": {
        "output_dir": os.path.join(HOME_DIR, "reports"),
        "cache_file": os.path.join(HOME_DIR, "cache.sqlite3"),
        "ca_bundle": "",               # PEM file for TLS-inspecting corporate proxies
        "include_hostname": True,
        "include_username": False,
        "keep_reports": 30,            # delete older report sets beyond this count
        "workers": 4,
    },
    "inventory": {
        "include_os_packages": True,   # dpkg/rpm on Linux
        "include_system_apps": False,  # /System/Applications on macOS
        "language_packages": True,     # pip and npm packages installed outside projects
        "bundled_libraries": True,     # OpenSSL, curl, zlib, SQLite, ... and Electron inside app folders
        "bundled_time_budget": 120,    # seconds the bundled-library search may take
        "file_scan": True,             # Windows: portable apps + coverage gaps from running programs/shortcuts
        "exclude": [                   # case-insensitive regexes on the app name
            r"^Microsoft Visual C\+\+ .*Redistributable",
            r"^Microsoft \.NET .*(Runtime|Targeting Pack|Host|AppHost|Templates|Toolset)",
            r"^Windows SDK",
            r"^Windows Software Development Kit",
            r"\bUpdate for\b",
            r"\(KB\d+\)",
            r"^Security Update",
            r"Language Pack",
            r"^Microsoft Edge (Update|WebView2)",
            r"^vs_",
            r"^Intel\(R\) .*Driver",
            r"^NVIDIA .*(Driver|Container|PhysX)",
            r"^Mozilla Maintenance Service$",
            r"^Microsoft Visual Studio Installer$",
            r"^Microsoft Windows Application Compatibility Fix Database$",
        ],
    },
    "sources": {
        "nvd": True,
        "nvd_api_key": "",             # or env NVD_API_KEY (strongly recommended)
        "heuristic_cpe": True,         # guess the NVD product for identified apps not in the catalog
        "guess_unresolved": False,     # also guess from raw names of unidentified apps (noisy)
        "osv": True,                   # Debian/Ubuntu/Rocky/Alma packages
        "osv_detail_limit": 3000,      # max distinct OSV advisories to fetch details for
        "releases": True,              # Homebrew + Repology latest-version lookups
        "max_apps": 0,                 # 0 = no limit (useful to cap NVD time)
    },
    "identity": {
        "enabled": True,
        # Weekly-rebuilt index (winget + Homebrew). The copy bundled with the
        # package is used when this is empty or unreachable.
        "index_url": "https://github.com/HarshDhussa1008/patchscout/releases/download/identity-index/identity-index.json.gz",
        "cache_path": os.path.join(HOME_DIR, "identity-index.json.gz"),
        "refresh_days": 7,
    },
    "report": {
        "min_severity": "LOW",         # hide vulns below this in summaries
        "top_n": 15,                   # rows in the summary tables
    },
    "notify": {
        "only_if_findings": False,     # skip sending when nothing is vulnerable/outdated
        "teams": {"enabled": False, "webhook_url": ""},   # or env PATCHSCOUT_TEAMS_WEBHOOK
        "email": {
            "enabled": False,
            "smtp_host": "",
            "smtp_port": 587,
            "starttls": True,
            "use_ssl": False,
            "username": "",
            "password": "",            # or env PATCHSCOUT_SMTP_PASSWORD
            "from": "",
            "to": [],
            "subject_prefix": "[PatchScout]",
        },
    },
}

DEFAULT_CONFIG_PATHS = [
    os.path.join(os.getcwd(), "patchscout.toml"),
    os.path.join(HOME_DIR, "config.toml"),
    os.path.join(HOME_DIR, "config.json"),
]


def _merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


def _read_file(path: str) -> Dict[str, Any]:
    with open(path, "rb") as fh:
        raw = fh.read()
    if path.endswith(".json"):
        return json.loads(raw)
    try:
        import tomllib  # Python 3.11+
    except ImportError:  # pragma: no cover
        raise SystemExit(
            f"Reading {path} needs Python 3.11+ (tomllib). Use a .json config instead."
        )
    return tomllib.loads(raw.decode("utf-8"))


def load_config(path: Optional[str] = None) -> Dict[str, Any]:
    cfg = copy.deepcopy(DEFAULTS)
    candidates = [path] if path else DEFAULT_CONFIG_PATHS
    for p in candidates:
        if p and os.path.isfile(p):
            _merge(cfg, _read_file(p))
            cfg["_path"] = p
            break
    else:
        if path:
            raise SystemExit(f"Config file not found: {path}")

    env = os.environ
    if env.get("NVD_API_KEY"):
        cfg["sources"]["nvd_api_key"] = env["NVD_API_KEY"]
    if env.get("PATCHSCOUT_TEAMS_WEBHOOK"):
        cfg["notify"]["teams"]["webhook_url"] = env["PATCHSCOUT_TEAMS_WEBHOOK"]
        cfg["notify"]["teams"]["enabled"] = True
    if env.get("PATCHSCOUT_SMTP_PASSWORD"):
        cfg["notify"]["email"]["password"] = env["PATCHSCOUT_SMTP_PASSWORD"]
    if env.get("PATCHSCOUT_CA_BUNDLE"):
        cfg["general"]["ca_bundle"] = env["PATCHSCOUT_CA_BUNDLE"]

    for key in ("output_dir", "cache_file", "ca_bundle"):
        if cfg["general"][key]:
            cfg["general"][key] = os.path.expanduser(cfg["general"][key])
    return cfg
