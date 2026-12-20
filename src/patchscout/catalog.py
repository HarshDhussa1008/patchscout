"""Curated mapping from installed-app names to lookup identifiers.

Matching a display name like "Google Chrome" to its NVD CPE product
("google:chrome") and its release feed is the hard part of this whole tool.
This catalog makes the popular apps reliable; anything else falls back to
heuristics (see sources/nvd.py and sources/releases.py) and is marked as
lower confidence in the report.

Each entry:
  match     case-insensitive regex tested against the app name (or package id)
  cpe       NVD CPE "vendor:product" (CPE 2.3 escaping, e.g. notepad\\+\\+)
  cask      Homebrew cask token, for the latest version
  formula   Homebrew formula name, for the latest version
  repology  Repology project name, for the latest version
  winget    regex on the winget PackageIdentifier (see identity.py)

A cpe of "-" means "known product, not tracked in NVD": it is reported as
not assessed instead of being matched to a similar-sounding NVD product.

Contributions welcome: this list is the easiest place to improve accuracy.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional

from patchscout.models import App


@dataclass(frozen=True)
class CatalogEntry:
    match: str
    cpe: str = ""
    cask: str = ""
    formula: str = ""
    repology: str = ""
    winget: str = ""


CATALOG: List[CatalogEntry] = [
    CatalogEntry(r"^google chrome$|^google-chrome(-stable)?$|^com\.google\.chrome$", "google:chrome", cask="google-chrome", winget=r"Google\.Chrome(\..+)?"),
    CatalogEntry(r"^mozilla firefox|^firefox$|^org\.mozilla\.firefox$", "mozilla:firefox", cask="firefox", repology="firefox", winget=r"Mozilla\.Firefox(\..+)?"),
    CatalogEntry(r"^mozilla thunderbird|^thunderbird$", "mozilla:thunderbird", cask="thunderbird", repology="thunderbird", winget=r"Mozilla\.Thunderbird(\..+)?"),
    CatalogEntry(r"^microsoft edge$|^microsoft-edge(-stable)?$", "microsoft:edge_chromium", cask="microsoft-edge", winget=r"Microsoft\.Edge(\.Beta|\.Dev|\.Canary)?"),
    CatalogEntry(r"^brave( browser)?$|^brave-browser$", "brave:brave", cask="brave-browser", winget=r"Brave\.Brave(\..+)?"),
    CatalogEntry(r"^opera$", "opera:opera_browser", cask="opera", winget=r"Opera\.Opera(\..+)?"),
    CatalogEntry(r"^zoom( workplace)?$|^zoom\.us$|^zoom$", "zoom:meetings", cask="zoom", winget=r"Zoom\.Zoom(\..+)?"),
    CatalogEntry(r"^slack$|^com\.slack\.slack$", "slack:slack", cask="slack", winget=r"SlackTechnologies\.Slack(\..+)?"),
    CatalogEntry(r"^microsoft teams( \(work or school\)| classic| \(personal\))?$|^com\.microsoft\.teams2?$", "microsoft:teams", cask="microsoft-teams", winget=r"Microsoft\.Teams(\..+)?"),
    CatalogEntry(r"^discord$", "discord:discord", cask="discord", winget=r"Discord\.Discord(\..+)?"),
    CatalogEntry(r"^(microsoft )?visual studio code$|^code$|^com\.visualstudio\.code", "microsoft:visual_studio_code", cask="visual-studio-code", repology="vscode", winget=r"Microsoft\.VisualStudioCode(\.Insiders)?"),
    CatalogEntry(r"^notepad\+\+", r"notepad-plus-plus:notepad\+\+", repology="notepad++", winget=r"Notepad\+\+\.Notepad\+\+"),
    CatalogEntry(r"^7-zip", "7-zip:7-zip", repology="7zip", winget=r"7zip\.7zip"),
    CatalogEntry(r"^winrar", "rarlab:winrar", winget=r"RARLab\.WinRAR"),
    CatalogEntry(r"^vlc( media player)?$|^vlc$", "videolan:vlc_media_player", cask="vlc", repology="vlc", winget=r"VideoLAN\.VLC"),
    CatalogEntry(r"^git( version [\d.]+)?$|^git$", "git-scm:git", formula="git", repology="git", winget=r"Git\.Git"),
    CatalogEntry(r"^github desktop$", "github:github_desktop", cask="github", winget=r"GitHub\.GitHubDesktop(\..+)?"),
    CatalogEntry(r"^node\.?js$|^node$", "nodejs:node.js", formula="node", repology="node.js", winget=r"OpenJS\.NodeJS(\..+)?"),
    CatalogEntry(r"^python \d", "python:python", repology="python", winget=r"Python\.Python\.\d+(\.\d+)?"),
    CatalogEntry(r"^docker desktop$|^docker$", "docker:desktop", cask="docker-desktop", winget=r"Docker\.DockerDesktop"),
    CatalogEntry(r"^postman$", "postman:postman", cask="postman", winget=r"Postman\.Postman(\.arm64)?"),
    CatalogEntry(r"^putty", "putty:putty", repology="putty", winget=r"PuTTY\.PuTTY"),
    CatalogEntry(r"^winscp", "winscp:winscp", repology="winscp", winget=r"WinSCP\.WinSCP(\..+)?"),
    CatalogEntry(r"^filezilla", "filezilla-project:filezilla_client", repology="filezilla"),
    CatalogEntry(r"^wireshark", "wireshark:wireshark", cask="wireshark-app", repology="wireshark", winget=r"WiresharkFoundation\.Wireshark"),
    CatalogEntry(r"^keepass(\b| )", "keepass:keepass", repology="keepass", winget=r"DominikReichl\.KeePass(\..+)?"),
    CatalogEntry(r"^keepassxc", "keepassxc:keepassxc", cask="keepassxc", repology="keepassxc", winget=r"KeePassXCTeam\.KeePassXC"),
    CatalogEntry(r"^teamviewer", "teamviewer:teamviewer", cask="teamviewer", winget=r"TeamViewer\.TeamViewer(\..+)?"),
    CatalogEntry(r"^anydesk", "anydesk:anydesk", cask="anydesk", winget=r"AnyDesk\.AnyDesk"),
    CatalogEntry(r"^libreoffice", "libreoffice:libreoffice", cask="libreoffice", repology="libreoffice", winget=r"TheDocumentFoundation\.LibreOffice(\.PreRelease)?"),
    CatalogEntry(r"^gimp", "gimp:gimp", cask="gimp", repology="gimp", winget=r"GIMP\.GIMP(\.\d+)?"),
    CatalogEntry(r"^inkscape", "inkscape:inkscape", cask="inkscape", repology="inkscape", winget=r"Inkscape\.Inkscape"),
    CatalogEntry(r"^audacity", "audacityteam:audacity", cask="audacity", repology="audacity", winget=r"Audacity\.Audacity"),
    CatalogEntry(r"^obs studio|^obs$", "obsproject:obs_studio", cask="obs", repology="obs-studio", winget=r"OBSProject\.OBSStudio(\..+)?"),
    CatalogEntry(r"^adobe acrobat reader|^adobe acrobat \(64-bit\)|^adobe acrobat dc", "adobe:acrobat_reader_dc", cask="adobe-acrobat-reader", winget=r"Adobe\.Acrobat\.Reader\..+"),
    CatalogEntry(r"^iterm2?$|^iterm$", "iterm2:iterm2", cask="iterm2"),
    CatalogEntry(r"^openvpn connect", "openvpn:openvpn_connect", cask="openvpn-connect", winget=r"OpenVPNTechnologies\.OpenVPNConnect"),
    CatalogEntry(r"^openssl$|^libssl\d", "openssl:openssl", formula="openssl@3", repology="openssl"),
    CatalogEntry(r"^curl$", "haxx:curl", formula="curl", repology="curl", winget=r"cURL\.cURL"),
    CatalogEntry(r"^openssh(-client|-server)?$", "openbsd:openssh", repology="openssh"),
    CatalogEntry(r"^sudo$", "sudo_project:sudo", repology="sudo"),
    CatalogEntry(r"^intellij idea", "jetbrains:intellij_idea", cask="intellij-idea", winget=r"JetBrains\.IntelliJIDEA(\..+)?"),
    CatalogEntry(r"^pycharm", "jetbrains:pycharm", cask="pycharm", winget=r"JetBrains\.PyCharm(\..+)?"),
    CatalogEntry(r"^(oracle )?virtualbox", "oracle:vm_virtualbox", cask="virtualbox", repology="virtualbox", winget=r"Oracle\.VirtualBox"),
    CatalogEntry(r"^vmware workstation", "vmware:workstation"),
    CatalogEntry(r"^vmware fusion", "vmware:fusion"),
    CatalogEntry(r"^dbeaver", "dbeaver:dbeaver", cask="dbeaver-community", repology="dbeaver", winget=r"DBeaver\.DBeaver\..+"),
    CatalogEntry(r"^signal$", "signal:signal-desktop", cask="signal", winget=r"OpenWhisperSystems\.Signal(\..+)?"),
    CatalogEntry(r"^telegram( desktop)?$", "telegram:telegram_desktop", cask="telegram-desktop", winget=r"Telegram\.TelegramDesktop(\..+)?"),
    CatalogEntry(r"^whatsapp$", "whatsapp:whatsapp_desktop", cask="whatsapp"),
    CatalogEntry(r"^spotify$", "spotify:spotify", cask="spotify", winget=r"Spotify\.Spotify"),
    CatalogEntry(r"^dropbox$", "dropbox:dropbox", cask="dropbox", winget=r"Dropbox\.Dropbox"),
    CatalogEntry(r"^1password", "1password:1password", cask="1password", winget=r"AgileBits\.1Password(\.Beta)?"),
    CatalogEntry(r"^tableau desktop", "tableau:tableau_desktop", winget=r"Tableau\.Desktop"),
    # the new Outlook (a Store app, versions 1.yyyy.mmdd) is not classic Outlook, which NVD tracks
    # as microsoft:outlook with 16.x versions; matching it by name gives wrong CVEs
    CatalogEntry(r"^outlook for windows$|^microsoft\.outlookforwindows$", "-", winget=r"Microsoft\.Outlook"),
    CatalogEntry(r"^claude$|^com\.anthropic\.claudefordesktop$", "-", cask="claude", winget=r"Anthropic\.Claude"),   # desktop app: not in NVD
    CatalogEntry(r"^claude code$", "anthropic:claude_code", cask="claude-code", winget=r"Anthropic\.ClaudeCode"),
    CatalogEntry(r"^python launcher$", "-", winget=r"Python\.Launcher"),   # not CPython itself
    CatalogEntry(r"^python install manager$|^python manager$", "-", winget=r"Python\.PythonInstallManager"),
    CatalogEntry(r"^wazuh agent$|^wazuh$", "wazuh:wazuh", winget=r"Wazuh\.WazuhAgent"),
    CatalogEntry(r"^globalprotect$", "paloaltonetworks:globalprotect"),
    CatalogEntry(r"^crowdstrike (windows |falcon )?sensor$|^falcon$", "crowdstrike:falcon"),
    CatalogEntry(r"^foxit pdf reader|^foxit reader", "foxit:pdf_reader", cask="foxitreader", winget=r"Foxit\.FoxitReader(\..+)?"),
    CatalogEntry(r"^foxit pdf editor|^foxit phantompdf", "foxit:pdf_editor", cask="foxit-pdf-editor", winget=r"Foxit\.PhantomPDF(\..+)?"),
    CatalogEntry(r"^ffmpeg$", "ffmpeg:ffmpeg", formula="ffmpeg", repology="ffmpeg"),
    CatalogEntry(r"^hashicorp terraform$|^terraform$", "hashicorp:terraform", formula="terraform", winget=r"Hashicorp\.Terraform"),
    CatalogEntry(r"^java (\d+ )?update|^java\(tm\)|^jre", "oracle:jre", winget=r"Oracle\.JavaRuntimeEnvironment"),
]

_COMPILED = [(re.compile(e.match, re.IGNORECASE), e) for e in CATALOG]


def lookup(app: App, identity=None) -> Optional[CatalogEntry]:
    """Catalog entry for an app: by resolved identity first, then by name."""
    if identity is not None:
        for rx, entry in _COMPILED:
            if identity.source == "winget" and entry.winget and re.fullmatch(entry.winget, identity.id, re.IGNORECASE):
                return entry
            if identity.source == "homebrew-cask" and entry.cask == identity.id:
                return entry
            if identity.source == "homebrew-formula" and entry.formula and entry.formula == identity.id:
                return entry
    candidates = [app.name, app.identifier]
    for rx, entry in _COMPILED:
        if any(c and rx.search(c) for c in candidates):
            return entry
    return None
