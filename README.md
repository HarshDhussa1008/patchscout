# PatchScout

**A small background agent for Windows, macOS and Linux laptops.** It lists the
applications installed on the machine, finds known vulnerabilities (CVEs) for
the installed versions, checks for newer releases, and sends a short summary
to **Microsoft Teams** or **email**.

- **No dependencies.** It uses only the Python standard library (3.10+), so it
  installs on locked-down corporate laptops without pulling anything from PyPI.
- **No admin rights needed.** It reads the same data as "Apps & features" or
  `/Applications`, and schedules itself as a per-user task.
- **Free data sources.** NVD, OSV.dev, the Homebrew API and Repology. API keys
  are optional.

> Status: proof of concept. Matching app names to vulnerability databases is
> hard. Read [Accuracy and limitations](#accuracy-and-limitations) before you
> rely on the results.

```
┌─────────────┐   ┌────────────────────────┐   ┌──────────────────────┐   ┌──────────────┐
│  Inventory  │──▶│  Identify              │──▶│  Look up             │──▶│  Report      │
│  registry / │   │  ProductCode/bundle ID │   │  NVD CVEs + CISA KEV │   │  JSON · CSV  │
│  .app / dpkg│   │  → winget / Homebrew   │   │  OSV (Linux pkgs)    │   │  MD · HTML   │
│  rpm / snap │   │  → curated CPE catalog │   │  winget / Homebrew   │   │  Teams/email │
└─────────────┘   └────────────────────────┘   └──────────────────────┘   └──────────────┘
```

See [`examples/sample-report.md`](examples/sample-report.md) for what a report looks like.

## Quick start

You need **Python 3.10 or newer**. Git isn't required: pip downloads the zip.

**Windows** (PowerShell):

```powershell
py --version     # must be 3.10+; if missing, install Python from python.org or the Microsoft Store
py -m pip install --user https://github.com/HarshDhussa1008/patchscout/archive/refs/heads/main.zip
```

**macOS / Linux**:

```bash
python3 --version   # must be 3.10+ (macOS's built-in python3 is often 3.9: use python.org or `brew install python`)
python3 -m pip install --user https://github.com/HarshDhussa1008/patchscout/archive/refs/heads/main.zip
```

If pip refuses with "externally-managed-environment" (common with Homebrew
Python and recent Linux distributions), install into a virtual environment:

```bash
python3 -m venv ~/.patchscout-venv
~/.patchscout-venv/bin/pip install https://github.com/HarshDhussa1008/patchscout/archive/refs/heads/main.zip
# then run ~/.patchscout-venv/bin/patchscout
```

If the `patchscout` command isn't found, its folder isn't on your PATH: run
`py -m patchscout` on Windows or `python3 -m patchscout` on macOS/Linux instead.
To update later, rerun the install command with `--upgrade`.

Then try it:

```bash
patchscout inventory                    # what is installed? (no network)
patchscout scan --max-apps 20 --print   # quick trial: CVEs + latest versions for 20 apps
patchscout scan                         # full scan, reports in ~/.patchscout/reports
```

A [free NVD API key](https://nvd.nist.gov/developers/request-an-api-key) makes
scans about 10x faster (`setx NVD_API_KEY "..."` on Windows,
`export NVD_API_KEY="..."` on macOS/Linux, or `nvd_api_key` in the config file).

Each scan writes four files:

| File | What it holds |
|---|---|
| `patchscout-<host>-<time>.json` | The summary and the full scan, for machines and dashboards |
| `...-inventory.csv` | Every app with its version, latest version, CVE count and CVE IDs. Opens in Excel |
| `....md` / `....html` | A readable summary. The HTML is the email body |

## What it checks

| Platform | Inventory source | Vulnerabilities | Latest version |
|---|---|---|---|
| Windows | Registry Uninstall keys (HKLM 64/32-bit, HKCU), MSIX/Store packages (`Get-AppxPackage`), and portable apps found through running programs, shortcuts and common folders | NVD | Homebrew cask/formula, Repology |
| macOS | `/Applications`, `~/Applications` (Info.plist), Homebrew | NVD | Homebrew, Repology |
| Linux | dpkg / rpm, snap, flatpak | **OSV.dev** for distro packages (Debian, Ubuntu, Rocky, Alma); NVD for desktop apps | Homebrew, Repology |

| All | **pip and npm packages** installed outside projects: every Python install's site-packages (python.org, install manager, Store, `--user`, pipx, uv tools, conda, Homebrew), and global `node_modules` (npm -g, nvm, fnm, Homebrew, Node's own folder) with the dependencies each tool ships | **OSV.dev** (exact per-package data from GitHub advisories and PyPA) | The release that fixes the advisories found |

| All | **Libraries bundled inside apps**: Electron (with its Chromium version) in apps such as Slack, Discord, Postman or VS Code; OpenSSL, curl, zlib, SQLite, libpng, expat and libxml2 copies in app folders | OSV.dev for Electron; NVD for the native libraries | The release that fixes the CVEs found |

CVEs that CISA lists as **Known Exploited** are flagged and sorted to the top.
Libraries get their own report section, one row per library however many
environments carry a copy, with the versions affected, the release that fixes
them, and where they live (for example `Python 3.11 (user), uv tool litellm`).
`patchscout inventory` prints only their count; add `--packages` to list them.
Turn this off with `language_packages = false` under `[inventory]`.

### Libraries inside apps

Apps often ship their own copy of a library, and a Windows, macOS or browser
update does not fix it: only updating the app does. PatchScout searches
application folders (Program Files, per-user app folders, Store app folders,
`/Applications`, `/opt`) for:

- **Electron apps.** The Electron and Chromium versions are read from the
  app's main program ("Electron/33.2.0", "Chrome/130.0.6723.118") or, on
  macOS, from Electron Framework. Electron's own advisories come from OSV.
- **Native libraries**, recognised by file name: OpenSSL, curl, zlib, SQLite,
  libpng, expat and libxml2. The version is the text the library embeds
  ("OpenSSL 3.0.13 30 Jan 2024", "libcurl/8.5.0") or, on Windows, its
  version resource. CVEs come from NVD, evaluated against that version.

Each library gets one row in the report, with the apps that ship it, for
example `OpenSSL 3.0.13 · inside Git, Python 3.11.9`. Libraries the operating
system's package manager owns are left to the OS scan. The search stops after
`bundled_time_budget` seconds (default 120); turn it off with
`bundled_libraries = false` under `[inventory]`. Static copies compiled into
a program, and libraries whose build carries no version text, are not found.

### Coverage check (Windows)

No single list of installed software is complete. Zip-extracted tools, apps
copied into place and leftovers from removed installers never register
anywhere. So PatchScout also looks at what is actually there:

- every **running program**, every **Start Menu and Desktop shortcut**, and
  `.exe` files in the usual portable-app folders (`%LOCALAPPDATA%\Programs`,
  Downloads, Desktop, `C:\Tools`, `~\Tools`, `~\bin`);
- for each, it reads the product name, version and company stamped into the file.

Files that belong to Windows or to an app already in the inventory are
ignored. Portable apps in user folders are added to the inventory (source
`windows-file`) and checked like any other app. Whatever is left is listed
under **Coverage gaps** in the report: programs under Program Files with no
installer record, and running programs that carry no version information.
That list shows where the inventory is incomplete instead of hiding it.
Turn it off with `file_scan = false` under `[inventory]`.

## Send the summary to Teams

Microsoft has retired the old Office 365 "Incoming Webhook" connectors. Use a **Workflows** webhook instead:

1. In the Teams channel, open **⋯ → Workflows**. Choose the template
   **"Post to a channel when a webhook request is received"** and copy the URL it gives you.
2. Set the URL and send a test message:

```bash
export PATCHSCOUT_TEAMS_WEBHOOK="https://...logic.azure.com/..."   # Windows: setx PATCHSCOUT_TEAMS_WEBHOOK "..."
patchscout notify --test
patchscout scan --notify
```

## Send the summary by email

```bash
patchscout init-config        # writes ~/.patchscout/config.toml (permissions 600)
```

```toml
[notify.email]
enabled = true
smtp_host = "smtp.office365.com"
smtp_port = 587
username = "patchscout@example.com"
from = "patchscout@example.com"
to = ["security-team@example.com"]
# password: set PATCHSCOUT_SMTP_PASSWORD, or put it here
```

The email has an HTML summary, with the JSON report and the CSV inventory attached.

## Run it in the background

```bash
patchscout schedule install --every-hours 24 --dry-run   # shows exactly what it will do
patchscout schedule install --every-hours 24
patchscout schedule status
patchscout schedule uninstall
```

| OS | Mechanism (per user, no admin) |
|---|---|
| Windows | Task Scheduler task `PatchScout`, run with `pythonw`, so no console window appears |
| macOS | launchd agent `~/Library/LaunchAgents/io.github.patchscout.agent.plist`, low priority |
| Linux | systemd user timer (`patchscout.timer`), or a crontab line if systemd is not available |

If you would rather not use an OS scheduler (for example in a container), run
`patchscout daemon --every-hours 24`.

> Scheduled runs **do not see variables exported in your shell**. Use
> `setx` on Windows, or put the settings in `~/.patchscout/config.toml`.

## Configuration

Every setting is optional. `patchscout init-config` writes a commented example
([`config.example.toml`](src/patchscout/config.example.toml)). Config is read in this order:
`--config FILE`, then `./patchscout.toml`, then `~/.patchscout/config.toml`, then `~/.patchscout/config.json`.

| Environment variable | Purpose |
|---|---|
| `NVD_API_KEY` | [Free NVD key](https://nvd.nist.gov/developers/request-an-api-key). Raises the limit from 5 to 50 requests per 30 s, so scans are about 10x faster. **Recommended.** |
| `PATCHSCOUT_TEAMS_WEBHOOK` | Teams Workflows webhook URL. Setting it enables Teams |
| `PATCHSCOUT_SMTP_PASSWORD` | SMTP password |
| `PATCHSCOUT_CA_BUNDLE` | PEM CA bundle for corporate proxies that inspect TLS. `HTTPS_PROXY` is honoured automatically |

Useful options: `report.min_severity`, `notify.only_if_findings` (stay quiet on clean
machines), `sources.max_apps`, `inventory.exclude` (regexes for noise such as
redistributables and drivers).

## How apps are identified

Matching free-text names like "7-Zip 23.01 (x64)" to vulnerability databases
is the hard part. Commercial scanners solve it with large, curated product
catalogs. PatchScout gets most of the way there with **open, community-maintained
data**, and it **refuses to guess** when it can't identify an app.

1. **Strong identifiers first.**
   - Windows: the Uninstall registry key name, which is the app's ProductCode.
     It's looked up in [winget-pkgs](https://github.com/microsoft/winget-pkgs)
     (about 17,000 packages), whose manifests record the exact ProductCode,
     DisplayName and Publisher each installer writes. This is how
     `winget upgrade` recognises installed apps.
   - Windows MSIX/Store packages (Claude, the new Teams, Windows Terminal):
     the PackageFamilyName (`Claude_pzs8sxrjxfjjc`), which winget manifests
     also record. Runtimes, frameworks and Windows' own inbox apps are skipped.
   - macOS: the bundle ID (`com.google.Chrome`), looked up among the bundle
     IDs that [Homebrew casks](https://formulae.brew.sh/cask/) (about 7,000) install.
2. **Names as a fallback, with checks.** Names are normalised: versions,
   architecture and language tags are removed. The publisher must agree.
   Side-by-side packages (Python 3.11 and 3.12, JDK 17 and 21) are told apart
   by the installed version.
3. **Product to CPE.** For [about 55 popular apps](src/patchscout/catalog.py),
   a hand-checked NVD product is used (marked `catalog`). For other
   identified apps, the CPE is searched using the app's *canonical* name and
   publisher (marked `heuristic`).
4. **No identity: no guess.** Such apps are listed as **Not assessed** in the
   report instead of being guessed. Set `sources.guess_unresolved = true` if
   you want guesses anyway.

The index is about 1 MB gzipped. A copy is bundled with the package, and the
[`identity-index` workflow](.github/workflows/identity-index.yml) rebuilds it
every week and publishes it as a release asset. Agents download it at most
once a week. To build it yourself, run `python tools/build_identity_index.py --help`.

In a test of 36 typical corporate Windows entries, 29 were identified, all
correctly. The remaining 7 were security agents, OEM utilities, runtimes and
in-house tools, all reported as not assessed. Every unidentified app comes
from a short list you can fix once, by adding it to the catalog.

## Accuracy and limitations

- **Version checks are done locally.** PatchScout downloads a product's CVEs
  once (cached) and evaluates each CVE's version ranges and "only on
  platform X" conditions itself. This was verified against the live API:
  NVD's own version filter misses range-based records. For example, it
  returned none of the 15 CVEs affecting 7-Zip 23.01, including the
  actively exploited CVE-2025-0411. Records with no version information at
  all are ignored, because they would flag every version forever.
- **Linux distro packages use OSV only.** Ubuntu and Debian back-port fixes
  without changing the upstream version, so these packages are not compared
  with upstream releases. OSV's per-distro data, with the distro's own
  severity priority, is the accurate source. Binary packages are grouped by
  source package. CISA KEV flags currently come only from NVD.
- **"Latest version" comes from package-manager metadata.** It can lag
  vendor releases by a day or two. It can also differ for apps with
  per-platform version schemes, such as Microsoft Office.
- **NVD sometimes files several components under one product.** Wazuh's
  agent and server share `wazuh:wazuh`, so an agent install can be shown
  CVEs that only affect the server. Microsoft 365 Apps CVEs carry no version
  ranges in NVD, so Office is reported as not assessed.
- **Old installs produce long lists.** Chrome 120 matches about 4,000 CVEs
  in late 2026. The summary shows counts and the top 3 per app; the
  JSON/CSV hold everything.
- **First scans are slow without an NVD key** (about 6 s per request). Results
  are cached in `~/.patchscout/cache.sqlite3`: CVEs for 1 day, CPE matches for 30 days.
- **Not covered yet:** browser extensions, OS-level patches (Windows KBs,
  macOS updates), project virtualenvs and `node_modules` inside source trees,
  libraries compiled into a program, JARs, Scoop/Chocolatey, and other
  users' per-user installs. The coverage check (Windows only for now) lists
  running programs that none of the collectors explain.

## Privacy

`patchscout scan --offline` makes no network calls. Otherwise, product names
and versions go to the public APIs listed in [SECURITY.md](SECURITY.md), and
the summary goes only to the channels you configure. The hostname appears in
reports by default; set `include_hostname = false` to leave it out. **Check
your organisation's policy before deploying this on corporate machines.**

## Fleet deployment ideas

- Push with Intune, Jamf or Ansible: the pip install above, a config file
  in `~/.patchscout/`, then `patchscout schedule install`.
- Freeze to a single executable with PyInstaller
  (`pyinstaller -F -n patchscout src/patchscout/__main__.py`) for machines without Python.
- Collect the JSON reports centrally, for example by email to a shared
  mailbox or a Power Automate flow that writes rows to a SharePoint list or
  Excel workbook.

## Roadmap

- [x] Identity resolution through winget ProductCodes and Homebrew bundle IDs
- [x] Inventory: Microsoft Store (MSIX/Appx) apps
- [x] Portable apps and coverage gaps from running programs and shortcuts (Windows)
- [x] pip and npm packages (global and per-user) checked with OSV
- [x] Libraries bundled inside apps (Electron, OpenSSL, curl, zlib, SQLite, libpng, expat, libxml2)
- [ ] Java runtimes and JARs inside apps; CEF/Chromium (non-Electron) apps
- [ ] Optional deep scan: project virtualenvs and node_modules
- [ ] Inventory: Scoop, Chocolatey, Mac App Store; coverage check on macOS/Linux
- [ ] Windows and macOS OS update level
- [ ] Read the signer from the executable (Authenticode)
- [ ] Fleet mode: rank "not assessed" apps across all machines to prioritise catalog work
- [ ] endoflife.date: flag end-of-life products (old Java, Python, Node)
- [ ] GitHub Security Advisories as a second CVE source
- [ ] Optional central collector with a fleet-wide dashboard
- [ ] Signed release binaries

## Development

```bash
git clone https://github.com/HarshDhussa1008/patchscout && cd patchscout
python -m unittest discover -s tests -t . -v   # offline, no network needed
PYTHONPATH=src python -m patchscout inventory
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Licence: [MIT](LICENSE).
