"""Version normalization, purl parsing, and affected-range satisfaction.

Detection determinism lives here. The LLM is never involved.

`version_in_range` returns a tri-state:
    True  -> version is within the affected range
    False -> version is outside the affected range
    None  -> version could not be resolved/parsed (caller treats as "Possibly affected")
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from ssc.models import PURL_TYPE_TO_ECOSYSTEM, Ecosystem

_OPS = ("<=", ">=", "==", "!=", "<", ">")


def normalize_name(name: str, ecosystem: Ecosystem) -> str:
    """Canonicalize a package name for matching."""
    n = name.strip()
    if ecosystem is Ecosystem.PYPI:
        # PEP 503: lowercase, collapse runs of -, _, . into a single -.
        return re.sub(r"[-_.]+", "-", n).lower()
    return n.lower()


def parse_purl(locator: str) -> tuple[Ecosystem, str, str | None] | None:
    """Parse a Package URL into (ecosystem, name, version-or-None).

    Examples:
        pkg:pypi/urllib3@2.6.3            -> (PYPI, "urllib3", "2.6.3")
        pkg:npm/%40babel/core@7.0.0       -> (NPM, "@babel/core", "7.0.0")
        pkg:githubactions/actions/checkout@v4 -> (GHA, "actions/checkout", "v4")
        pkg:pypi/urllib3                  -> (PYPI, "urllib3", None)
    """
    if not locator or not locator.startswith("pkg:"):
        return None
    body = locator[4:].split("#", 1)[0].split("?", 1)[0]
    if "@" in body:
        path, version = body.rsplit("@", 1)
        version = unquote(version) or None
    else:
        path, version = body, None
    parts = [p for p in path.split("/") if p]
    if len(parts) < 2:
        return None
    ptype = parts[0].lower()
    name = "/".join(unquote(p) for p in parts[1:])
    ecosystem = PURL_TYPE_TO_ECOSYSTEM.get(ptype, Ecosystem.OTHER)
    return ecosystem, name, version


def _coerce_version(s: str | None) -> Version | None:
    if not s:
        return None
    s = s.strip()
    if not s or s.upper() == "NOASSERTION":
        return None
    try:
        return Version(s)
    except InvalidVersion:
        # Tolerate a leading v (common for Go modules / GH Actions tags).
        try:
            return Version(s.lstrip("vV"))
        except InvalidVersion:
            return None


def _expand_caret_tilde(clause: str) -> list[str]:
    """Expand an npm-style ^/~ clause into comparator clauses.

    ^1.2.3 -> >=1.2.3,<2.0.0     (^0.2.3 -> >=0.2.3,<0.3.0; ^0.0.3 -> >=0.0.3,<0.0.4)
    ~1.2.3 -> >=1.2.3,<1.3.0
    """
    op, raw = clause[0], clause[1:].strip()
    v = _coerce_version(raw)
    if v is None:
        return [clause]  # leave it; will fail to parse later and be treated as unresolved
    major, minor, micro = (list(v.release) + [0, 0, 0])[:3]
    if op == "~":
        upper = f"{major}.{minor + 1}.0"
    else:  # caret
        if major > 0:
            upper = f"{major + 1}.0.0"
        elif minor > 0:
            upper = f"0.{minor + 1}.0"
        else:
            upper = f"0.0.{micro + 1}"
    return [f">={major}.{minor}.{micro}", f"<{upper}"]


def _eval_clause(version: Version, clause: str) -> bool | None:
    clause = clause.strip()
    if not clause:
        return True
    for op in _OPS:
        if clause.startswith(op):
            target = _coerce_version(clause[len(op):])
            if target is None:
                return None
            if op == ">=":
                return version >= target
            if op == "<=":
                return version <= target
            if op == ">":
                return version > target
            if op == "<":
                return version < target
            if op == "==":
                return version == target
            if op == "!=":
                return version != target
    # Bare version with no operator -> exact match.
    target = _coerce_version(clause)
    if target is None:
        return None
    return version == target


def _eval_generic(version_str: str, range_str: str) -> bool | None:
    version = _coerce_version(version_str)
    if version is None:
        return None
    # OR across " || " groups; AND across "," within a group.
    for group in range_str.split("||"):
        group = group.strip()
        if not group:
            continue
        clauses: list[str] = []
        for raw in group.split(","):
            raw = raw.strip()
            if not raw:
                continue
            if raw[0] in "^~":
                clauses.extend(_expand_caret_tilde(raw))
            else:
                clauses.append(raw)
        results = [_eval_clause(version, c) for c in clauses]
        if any(r is None for r in results):
            return None
        if all(results):
            return True
    return False


def version_in_range(
    version_str: str | None,
    range_str: str | None,
    ecosystem: Ecosystem,
) -> bool | None:
    """Tri-state membership of `version_str` in `range_str` for `ecosystem`."""
    # A None/empty range means "all versions are affected".
    if range_str is None or not range_str.strip():
        return True
    if not version_str:
        return None
    if ecosystem is Ecosystem.PYPI:
        try:
            spec = SpecifierSet(range_str)
        except InvalidSpecifier:
            return _eval_generic(version_str, range_str)
        try:
            return spec.contains(version_str, prereleases=True)
        except InvalidVersion:
            return None
    return _eval_generic(version_str, range_str)
