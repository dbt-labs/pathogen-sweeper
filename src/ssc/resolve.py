"""Resolve a target into a structured `Advisory` (package + affected range).

- CVE / GHSA / advisory URL -> GitHub GHSA advisory API (deterministic, structured).
- Freeform URL -> fetch the page and hand it to Bedrock for extraction.
- Bare package / package list -> used directly (ecosystem unknown -> match by name).

Only the freeform-URL path requires Bedrock; CVE and package inputs work with zero LLM.
"""

from __future__ import annotations

import re

import requests

from ssc.classify import (
    GHSA_RE,
    InputKind,
    classify,
    parse_package_spec,
    split_package_list,
)
from ssc.config import Settings
from ssc.inventory import GitHubClient
from ssc.models import GHSA_ECOSYSTEM_TO_ECOSYSTEM, Advisory, Ecosystem, TargetPackage

_USER_AGENT = "pathogen-sweeper/0.1 (+https://github.com/dbt-labs/pathogen-sweeper)"


def normalize_range(rng: str | None) -> str | None:
    """GHSA ranges like '>= 1.23, < 2.7.0' -> '>=1.23,<2.7.0'; bare '= 1.2' -> '==1.2'."""
    if not rng:
        return None
    compact = rng.replace(" ", "")
    # A lone '=' (not part of >= <= == !=) means an exact pin.
    compact = re.sub(r"(?<![<>=!])=(?!=)", "==", compact)
    return compact or None


def _patched(value) -> str | None:
    if isinstance(value, dict):
        return value.get("identifier")
    return value or None


def packages_from_advisory(adv: dict) -> list[TargetPackage]:
    pkgs: list[TargetPackage] = []
    for v in adv.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        name = pkg.get("name")
        if not name:
            continue
        eco = GHSA_ECOSYSTEM_TO_ECOSYSTEM.get((pkg.get("ecosystem") or "").lower(), Ecosystem.OTHER)
        pkgs.append(
            TargetPackage(
                name=name,
                ecosystem=eco,
                affected_range=normalize_range(v.get("vulnerable_version_range")),
                patched_version=_patched(v.get("first_patched_version")),
            )
        )
    return pkgs


def _advisory_from_json(adv: dict, *, label: str) -> Advisory:
    return Advisory(
        label=label,
        packages=packages_from_advisory(adv),
        cve=adv.get("cve_id"),
        ghsa=adv.get("ghsa_id"),
        summary=adv.get("summary"),
        description=adv.get("description"),
        source_url=adv.get("html_url"),
    )


def resolve_cve(cve: str, client: GitHubClient) -> Advisory:
    advisories = client.get_advisories_by_cve(cve)
    if not advisories:
        # No GHSA record (yet). Return an empty advisory; caller decides on NVD/Bedrock fallback.
        return Advisory(label=cve, cve=cve, packages=[])
    # Merge packages across all advisories that share this CVE (usually one).
    merged = _advisory_from_json(advisories[0], label=cve)
    for extra in advisories[1:]:
        merged.packages.extend(packages_from_advisory(extra))
    merged.cve = cve
    return merged


def resolve_ghsa(ghsa: str, client: GitHubClient) -> Advisory:
    adv = client.get_advisory(ghsa)
    if not adv:
        return Advisory(label=ghsa, ghsa=ghsa, packages=[])
    return _advisory_from_json(adv, label=adv.get("cve_id") or ghsa)


def resolve_url(url: str, client: GitHubClient, settings: Settings) -> Advisory:
    # Prefer the structured GHSA API when the URL references a known advisory.
    m = GHSA_RE.search(url)
    if m:
        return resolve_ghsa(m.group(0).upper(), client)
    cve_m = re.search(r"CVE-\d{4}-\d+", url, re.IGNORECASE)
    if cve_m:
        adv = resolve_cve(cve_m.group(0).upper(), client)
        if adv.packages:
            return adv
    # Freeform page: fetch text and extract via Bedrock.
    from ssc import bedrock  # lazy: only this path needs Bedrock

    resp = requests.get(url, headers={"User-Agent": _USER_AGENT}, timeout=30)
    resp.raise_for_status()
    return bedrock.extract_advisory(resp.text, source_url=url, settings=settings)


def resolve_packages(specs: list[str], *, label: str) -> Advisory:
    packages = []
    for spec in specs:
        name, rng = parse_package_spec(spec)
        packages.append(
            TargetPackage(name=name, ecosystem=Ecosystem.OTHER, affected_range=rng)
        )
    return Advisory(label=label, packages=packages)


def resolve(target: str, input_type: str, client: GitHubClient, settings: Settings) -> Advisory:
    kind = classify(target, input_type)
    if kind is InputKind.CVE:
        return resolve_cve(target.strip().upper(), client)
    if kind is InputKind.URL:
        return resolve_url(target.strip(), client, settings)
    if kind is InputKind.PACKAGE_LIST:
        specs = split_package_list(target)
        return resolve_packages(specs, label=", ".join(s.split()[0] for s in specs))
    # single package
    name, _ = parse_package_spec(target)
    return resolve_packages([target], label=name)
