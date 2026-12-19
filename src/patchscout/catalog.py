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


CATALOG: List[CatalogEntry] = [
    CatalogEntry(r"^google chrome$|^google-chrome(-stable)?$|^com\.google\.chrome$", "google:chrome", cask="google-chrome"),
    CatalogEntry(r"^mozilla firefox|^firefox$|^org\.mozilla\.firefox$", "mozilla:firefox", cask="firefox", repology="firefox"),
    CatalogEntry(r"^mozilla thunderbird|^thunderbird$", "mozilla:thunderbird", cask="thunderbird", repology="thunderbird"),
    CatalogEntry(r"^microsoft edge$|^microsoft-edge(-stable)?$", "microsoft:edge_chromium", cask="microsoft-edge"),
    CatalogEntry(r"^brave( browser)?$|^brave-browser$", "brave:brave", cask="brave-browser"),
    CatalogEntry(r"^opera$", "opera:opera_browser", cask="opera"),
    CatalogEntry(r"^zoom( workplace)?$|^zoom\.us$|^zoom$", "zoom:meetings", cask="zoom"),
    CatalogEntry(r"^slack$|^com\.slack\.slack$", "slack:slack", cask="slack"),
    CatalogEntry(r"^microsoft teams", "microsoft:teams", cask="microsoft-teams"),
    CatalogEntry(r"^discord$", "discord:discord", cask="discord"),
    CatalogEntry(r"^(microsoft )?visual studio code$|^code$|^com\.visualstudio\.code", "microsoft:visual_studio_code", cask="visual-studio-code", repology="vscode"),
    CatalogEntry(r"^notepad\+\+", r"notepad-plus-plus:notepad\+\+", repology="notepad++"),
    CatalogEntry(r"^7-zip", "7-zip:7-zip", repology="7zip"),
    CatalogEntry(r"^winrar", "rarlab:winrar"),
    CatalogEntry(r"^vlc( media player)?$|^vlc$", "videolan:vlc_media_player", cask="vlc", repology="vlc"),
    CatalogEntry(r"^git( version [\d.]+)?$|^git$", "git-scm:git", formula="git", repology="git"),
    CatalogEntry(r"^github desktop$", "github:github_desktop", cask="github"),
    CatalogEntry(r"^node\.?js$|^node$", "nodejs:node.js", formula="node", repology="node.js"),
    CatalogEntry(r"^python \d", "python:python", repology="python"),
    CatalogEntry(r"^docker desktop$|^docker$", "docker:desktop", cask="docker"),
    CatalogEntry(r"^postman$", "postman:postman", cask="postman"),
    CatalogEntry(r"^putty", "putty:putty", repology="putty"),
    CatalogEntry(r"^winscp", "winscp:winscp", repology="winscp"),
    CatalogEntry(r"^filezilla", "filezilla-project:filezilla_client", cask="filezilla", repology="filezilla"),
    CatalogEntry(r"^wireshark", "wireshark:wireshark", cask="wireshark", repology="wireshark"),
    CatalogEntry(r"^keepass(\b| )", "keepass:keepass", repology="keepass"),
    CatalogEntry(r"^keepassxc", "keepassxc:keepassxc", cask="keepassxc", repology="keepassxc"),
    CatalogEntry(r"^teamviewer", "teamviewer:teamviewer", cask="teamviewer"),
    CatalogEntry(r"^anydesk", "anydesk:anydesk", cask="anydesk"),
    CatalogEntry(r"^libreoffice", "libreoffice:libreoffice", cask="libreoffice", repology="libreoffice"),
    CatalogEntry(r"^gimp", "gimp:gimp", cask="gimp", repology="gimp"),
    CatalogEntry(r"^inkscape", "inkscape:inkscape", cask="inkscape", repology="inkscape"),
    CatalogEntry(r"^audacity", "audacityteam:audacity", cask="audacity", repology="audacity"),
    CatalogEntry(r"^obs studio|^obs$", "obsproject:obs_studio", cask="obs", repology="obs-studio"),
    CatalogEntry(r"^adobe acrobat reader|^adobe acrobat \(64-bit\)|^adobe acrobat dc", "adobe:acrobat_reader_dc", cask="adobe-acrobat-reader"),
    CatalogEntry(r"^iterm2?$|^iterm$", "iterm2:iterm2", cask="iterm2"),
    CatalogEntry(r"^openvpn connect", "openvpn:openvpn_connect", cask="openvpn-connect"),
    CatalogEntry(r"^openssl$|^libssl\d", "openssl:openssl", formula="openssl@3", repology="openssl"),
    CatalogEntry(r"^curl$", "haxx:curl", formula="curl", repology="curl"),
    CatalogEntry(r"^openssh(-client|-server)?$", "openbsd:openssh", repology="openssh"),
    CatalogEntry(r"^sudo$", "sudo_project:sudo", repology="sudo"),
    CatalogEntry(r"^intellij idea", "jetbrains:intellij_idea", cask="intellij-idea"),
    CatalogEntry(r"^pycharm", "jetbrains:pycharm", cask="pycharm"),
    CatalogEntry(r"^(oracle )?virtualbox", "oracle:vm_virtualbox", cask="virtualbox", repology="virtualbox"),
    CatalogEntry(r"^vmware workstation", "vmware:workstation"),
    CatalogEntry(r"^vmware fusion", "vmware:fusion", cask="vmware-fusion"),
    CatalogEntry(r"^dbeaver", "dbeaver:dbeaver", cask="dbeaver-community", repology="dbeaver"),
    CatalogEntry(r"^signal$", "signal:signal-desktop", cask="signal"),
    CatalogEntry(r"^telegram( desktop)?$", "telegram:telegram_desktop", cask="telegram-desktop"),
    CatalogEntry(r"^whatsapp$", "whatsapp:whatsapp_desktop", cask="whatsapp"),
    CatalogEntry(r"^spotify$", "spotify:spotify", cask="spotify"),
    CatalogEntry(r"^dropbox$", "dropbox:dropbox", cask="dropbox"),
    CatalogEntry(r"^1password", "1password:1password", cask="1password"),
    CatalogEntry(r"^tableau desktop", "tableau:tableau_desktop"),
    CatalogEntry(r"^java (\d+ )?update|^java\(tm\)|^jre", "oracle:jre"),
]

_COMPILED = [(re.compile(e.match, re.IGNORECASE), e) for e in CATALOG]


def lookup(app: App) -> Optional[CatalogEntry]:
    candidates = [app.name, app.identifier]
    for rx, entry in _COMPILED:
        if any(c and rx.search(c) for c in candidates):
            return entry
    return None
