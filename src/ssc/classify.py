"""Classify the user-supplied target and parse package specs.

Input kinds (precedence order):
    cve           -> "CVE-2026-44431"
    url           -> "https://..."
    package_list  -> "left-pad,colors,faker"
    package       -> "urllib3 <2.7.0" / "urllib3<2.7.0" / "lodash@4.17.21" / "left-pad"
"""

from __future__ import annotations

import enum
import re

CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE)
URL_RE = re.compile(r"^https?://", re.IGNORECASE)
GHSA_RE = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.IGNORECASE)

_NAME = r"@?[A-Za-z0-9._/-]+"


class InputKind(enum.StrEnum):
    CVE = "cve"
    URL = "url"
    PACKAGE_LIST = "package_list"
    PACKAGE = "package"


def classify(target: str, input_type: str = "auto") -> InputKind:
    t = target.strip()
    if input_type != "auto":
        return InputKind(input_type)
    if CVE_RE.match(t):
        return InputKind.CVE
    if URL_RE.match(t):
        return InputKind.URL
    if "," in t:
        return InputKind.PACKAGE_LIST
    return InputKind.PACKAGE


def parse_package_spec(spec: str) -> tuple[str, str | None]:
    """Split "name[ range]" into (name, range-or-None).

    "urllib3 <2.7.0"  -> ("urllib3", "<2.7.0")
    "urllib3<2.7.0"   -> ("urllib3", "<2.7.0")
    "urllib3>=1,<2"   -> ("urllib3", ">=1,<2")
    "lodash@4.17.21"  -> ("lodash", "==4.17.21")
    "left-pad"        -> ("left-pad", None)
    "@babel/core ^7"  -> ("@babel/core", "^7")
    """
    s = spec.strip()
    m = re.match(rf"^({_NAME})\s+(.+)$", s)
    if m:
        return m.group(1), m.group(2).strip()
    m = re.match(rf"^({_NAME}?)\s*([<>=!~^].*)$", s)
    if m and m.group(1):
        return m.group(1), m.group(2).strip()
    # npm-style exact pin "name@version" (ignore a leading scope @).
    at = s.find("@", 1)
    if at > 0:
        return s[:at], "==" + s[at + 1 :].strip()
    return s, None


def split_package_list(target: str) -> list[str]:
    return [p.strip() for p in target.split(",") if p.strip()]
