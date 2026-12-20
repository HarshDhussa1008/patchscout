"""Loose version parsing and comparison.

Application versions come in every shape ("120.0.6099.130", "6.3.0 (44805)",
"1:2.38.1-1ubuntu1", "v1.2.3-beta2", "23.01"). Exact semantics are impossible
in general, so this module aims for "right in the common cases".
"""

from __future__ import annotations

import re
from typing import List, Tuple, Union

_EPOCH = re.compile(r"^\d+:")
_DISTRO_REV = re.compile(
    r"(-[0-9][\w.~+]*"                                   # Debian/RPM revision "-1ubuntu2"
    r"|[+~][\w.~+]*"                                     # "+dfsg", "~bpo12"
    r"|\.(?:el|fc|mga)\d[\w.]*"                          # "1.2.el9"
    r"|(?<=\d)(?:ubuntu|deb\d|build|really|esm)[\w.~+]*"  # "3.137ubuntu1"
    r")$",
    re.IGNORECASE,
)
_TOKEN = re.compile(r"\d+|[a-zA-Z]+")
_PRE = {"dev": 0, "alpha": 1, "beta": 2, "pre": 3, "preview": 3, "rc": 4}

Token = Tuple[float, Union[int, str]]


def clean(version: str, strip_distro: bool = True) -> str:
    """Normalise a version string: drop epochs, a leading v, build metadata."""
    if not version:
        return ""
    v = version.strip()
    v = _EPOCH.sub("", v)
    v = v.split(",")[0]            # Homebrew casks: "1.2.3,4567"
    v = re.sub(r"^[vV](?=\d)", "", v)
    if strip_distro:
        prev = None
        while prev != v:           # "2.38.1-1ubuntu1.2" -> "2.38.1"
            prev = v
            v = _DISTRO_REV.sub("", v)
    return v.strip()


def _tokens(version: str) -> List[Token]:
    out: List[Token] = []
    for t in _TOKEN.findall(version):
        if t.isdigit():
            out.append((1, int(t)))
        else:
            low = t.lower()
            if low in _PRE:
                # pre-release words rank below the "no more tokens" padding
                out.append((0, _PRE[low]))
            else:
                # other letters ("1.1.1w") rank above it but below numbers
                out.append((0.75, low))
    return out


def compare(a: str, b: str) -> int:
    """Return -1, 0 or 1 like the old cmp()."""
    ta, tb = _tokens(clean(a)), _tokens(clean(b))
    for x, y in zip(ta, tb):
        if x != y:
            return 1 if x > y else -1
    if len(ta) == len(tb):
        return 0
    sign = 1 if len(ta) > len(tb) else -1
    for t in (ta if sign == 1 else tb)[min(len(ta), len(tb)):]:
        if t == (1, 0):          # 1.2 == 1.2.0
            continue
        if t[0] == 0:            # 2.0.0-beta1 < 2.0.0
            return -sign
        return sign              # 1.2.1 > 1.2, 1.1.1w > 1.1.1
    return 0


def numeric_parts(version: str) -> List[int]:
    return [int(t) for t in re.findall(r"\d+", clean(version))]


def is_outdated(installed: str, latest: str) -> bool | None:
    """True if `latest` is newer than `installed`; None if not comparable.

    When one version is a prefix of the other and the shorter one already
    has 3+ numeric parts ("6.3.0" vs "6.3.0.44805"), the difference is
    usually just a build number the installer does not report, so we treat
    them as equal.
    """
    ni, nl = numeric_parts(installed), numeric_parts(latest)
    if not ni or not nl:
        return None
    short = min(len(ni), len(nl))
    if short >= 3 and ni[:short] == nl[:short]:
        return False
    return compare(installed, latest) < 0


def decode_python_msi(version: str) -> str:
    """Python's Windows installer writes 3.14.6 as "3.14.6150.0"
    (micro * 1000 + 150 for a final release). Turn it back into 3.14.6."""
    parts = numeric_parts(version)
    if len(parts) >= 3 and parts[2] >= 1000:
        return f"{parts[0]}.{parts[1]}.{parts[2] // 1000}"
    return version


_NAME_VERSION = re.compile(r"(?<![\w.])(\d+(?:\.\d+){1,3})(?![\w.])")


def effective_version(name: str, version: str, python: bool = False) -> str:
    """The version to compare: decode known encodings, and prefer a more
    precise version embedded in the display name ("Python 3.14.6" whose
    DisplayVersion is only "3.14-64")."""
    v = decode_python_msi(version) if python else version
    have = numeric_parts(v)
    for m in _NAME_VERSION.finditer(name or ""):
        cand = numeric_parts(m.group(1))
        if have and len(cand) > len(have) and cand[: len(have)] == have:
            return m.group(1)
    return v
