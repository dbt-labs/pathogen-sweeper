"""Discover mode: proactively sweep supply-chain-threat sources for newly-disclosed
compromised packages, then run the detection backbone to see if any affect the org.

Writes a rich GitHub Actions Step Summary (rendered on the run page) detailing the
sources it looked at, what it found, and whether it continued on to assess impact.

State is a small per-source watermark map stored in Notion (notion.state_page_id), so
each run processes only disclosures newer than the stored watermark; on the first run
(no watermark) a source is seeded to its current max and nothing is processed.
"""

from __future__ import annotations

import datetime as dt
import time
from dataclasses import dataclass

import feedparser
import requests
import yaml

from ssc.config import Settings, env
from ssc.inventory import GitHubClient, detect
from ssc.models import Advisory, Assessment, TargetPackage
from ssc.resolve import packages_from_advisory, resolve_cve
from ssc.sinks import notion, step_summary

_USER_AGENT = "pathogen-sweeper/0.1 (+https://github.com/dbt-labs/pathogen-sweeper)"
_MAX_FEED_ENTRIES = 50
# Safety cap on KEV->GHSA resolutions in a single run (bounds API calls after a long gap).
_KEV_SAFETY_CAP = 150


@dataclass
class SourceResult:
    packages: list[TargetPackage]
    watermark: str | None
    new_items: int  # disclosures newer than the watermark that we examined
    status: str  # "seeded" | "processed" | "skipped: <reason>"


def _dedupe(packages: list[TargetPackage]) -> list[TargetPackage]:
    seen: set[tuple] = set()
    out: list[TargetPackage] = []
    for p in packages:
        key = (p.ecosystem.value, p.name.lower(), p.affected_range or "")
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out


def _entry_key(entry) -> str | None:
    t = entry.get("published_parsed") or entry.get("updated_parsed")
    return time.strftime("%Y-%m-%dT%H:%M:%S", t) if t else None


def _process_cisa_kev(src: dict, client: GitHubClient, watermark: str | None) -> SourceResult:
    """Resolve CISA KEV CVEs added after the watermark (by dateAdded) through GHSA."""
    resp = requests.get(src["url"], headers={"User-Agent": _USER_AGENT}, timeout=30)
    resp.raise_for_status()
    vulns = [
        v
        for v in resp.json().get("vulnerabilities", [])
        if v.get("cveID") and v.get("dateAdded")
    ]
    max_date = max((v["dateAdded"] for v in vulns), default=watermark)
    if watermark is None:
        return SourceResult([], max_date, 0, "seeded")
    new = sorted((v for v in vulns if v["dateAdded"] > watermark), key=lambda v: v["dateAdded"])
    cap = int(src.get("safety_cap", _KEV_SAFETY_CAP))
    packages: list[TargetPackage] = []
    for v in new[-cap:]:
        packages.extend(resolve_cve(v["cveID"], client).packages)
    return SourceResult(packages, max_date, len(new), "processed")


def _process_github_advisories(
    src: dict, client: GitHubClient, watermark: str | None
) -> SourceResult:
    """Malware advisories published after the watermark (by published_at) -> packages."""
    items: list[dict] = []
    for eco in src.get("ecosystems", [None]):
        items.extend(client.list_advisories(advisory_type="malware", ecosystem=eco))
    dated = [a for a in items if a.get("published_at")]
    max_pub = max((a["published_at"] for a in dated), default=watermark)
    if watermark is None:
        return SourceResult([], max_pub, 0, "seeded")
    new = [a for a in dated if a["published_at"] > watermark]
    packages: list[TargetPackage] = []
    for a in new:
        packages.extend(packages_from_advisory(a))
    return SourceResult(packages, max_pub, len(new), "processed")


def _process_feed(src: dict, settings: Settings, watermark: str | None) -> SourceResult:
    """RSS entries published after the watermark -> Bedrock extraction of named packages."""
    from ssc import bedrock
    from ssc.bedrock import BedrockUnavailable

    parsed = feedparser.parse(src["url"], agent=_USER_AGENT)
    keyed = [(_entry_key(e), e) for e in parsed.entries[:_MAX_FEED_ENTRIES]]
    max_key = max((k for k, _ in keyed if k), default=watermark)
    if watermark is None:
        return SourceResult([], max_key, 0, "seeded")
    new = [(k, e) for k, e in keyed if k and k > watermark]
    packages: list[TargetPackage] = []
    for _, e in new:
        text = f"{e.get('title', '')}\n\n{e.get('summary', '')}"
        try:
            packages.extend(bedrock.extract_compromised(text, settings=settings))
        except BedrockUnavailable as ex:
            print(f"[warn] discover: Bedrock unavailable for {src['name']}: {ex}")
            # Don't advance the watermark, so these entries are retried next run.
            return SourceResult(packages, watermark, len(new), "skipped: bedrock-unavailable")
    return SourceResult(packages, max_key, len(new), "processed")


def run(*, settings_path: str) -> int:
    from ssc.run import emit, github_token, run_url

    settings = Settings.load(settings_path)
    today = dt.date.today().isoformat()
    token, page_id = env("NOTION_TOKEN"), settings.notion.state_page_id

    if not (token and page_id):
        msg = (
            "Notion state is not configured (`NOTION_TOKEN` / `notion.state_page_id`); "
            "skipped to avoid re-alerting."
        )
        _write_summary(today, [msg])
        return 0
    try:
        state = notion.get_state(token, page_id)
    except Exception as e:  # noqa: BLE001
        _write_summary(today, [f"Could not read Notion state: {e}; skipped."])
        return 0

    with open(settings.discover.sources_path, encoding="utf-8") as f:
        sources = (yaml.safe_load(f) or {}).get("sources", [])
    client = GitHubClient(github_token(), timeout=settings.github.request_timeout)

    entries: list[dict] = []
    all_packages: list[TargetPackage] = []
    pkg_source: dict[tuple, str] = {}
    for src in sources:
        name, kind = src.get("name", "?"), src.get("kind", "")
        wm = state.get(name)
        entry = {"name": name, "kind": kind, "status": "", "before": wm, "after": wm,
                 "new_items": 0, "pkgs": 0}
        try:
            if kind == "cisa_kev":
                res = _process_cisa_kev(src, client, wm)
            elif kind == "github_advisories":
                res = _process_github_advisories(src, client, wm)
            elif kind == "rss":
                res = _process_feed(src, settings, wm)
            else:
                entry["status"] = f"skipped: unsupported kind '{kind}'"
                entries.append(entry)
                continue
            entry.update(status=res.status, after=res.watermark,
                         new_items=res.new_items, pkgs=len(res.packages))
            all_packages.extend(res.packages)
            for p in res.packages:
                key = (p.ecosystem.value, p.name.lower(), p.affected_range or "")
                pkg_source.setdefault(key, name)
            if res.watermark:
                state[name] = res.watermark
        except Exception as e:  # noqa: BLE001
            entry["status"] = f"error: {e}"
        entries.append(entry)

    packages = _dedupe(all_packages)
    sections = [_sources_section(entries), _packages_section(packages, pkg_source)]

    if packages:
        advisory = Advisory(
            label=f"threat-sweep {today}",
            packages=packages,
            summary="Discover-mode sweep of supply-chain threat sources.",
        )
        assessment = detect(advisory, settings, client, triaged_via="discover", run_url=run_url())

        from ssc import reachability

        reachability.assess(advisory, assessment, client, settings)

        notion_url = None
        if assessment.affected or assessment.possibly_affected:
            notion_url = emit(assessment, settings, advisory_url=None, write_step_summary=False)
        sections.append(_impact_section(assessment, notion_url))
    else:
        sections.append(
            "## Impact assessment\n\nNo new compromised packages found — impact assessment skipped."
        )

    _write_summary(today, sections)

    try:
        notion.set_state(token, page_id, state)
    except Exception as e:  # noqa: BLE001
        print(f"[warn] failed to persist discover state: {e}")
    return 0


def _write_summary(today: str, sections: list[str]) -> None:
    step_summary.write("\n".join([f"# Discover sweep — {today}", "", *sections]) + "\n")


def _sources_section(entries: list[dict]) -> str:
    lines = [
        "## Sources looked at",
        "",
        "| Source | Kind | Status | Watermark | New items | Packages |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for e in entries:
        wm = f"{e['before'] or '—'} → {e['after'] or '—'}"
        lines.append(
            f"| {e['name']} | {e['kind']} | {e['status']} | {wm} | {e['new_items']} | {e['pkgs']} |"
        )
    return "\n".join(lines)


def _packages_section(packages: list[TargetPackage], pkg_source: dict[tuple, str]) -> str:
    lines = [f"## New compromised packages ({len(packages)})"]
    if not packages:
        lines.append("\nNone this sweep.")
        return "\n".join(lines)
    lines.append("")
    for p in packages:
        src = pkg_source.get((p.ecosystem.value, p.name.lower(), p.affected_range or ""), "?")
        rng = p.affected_range or "all versions"
        lines.append(f"- `{p.name}` ({p.ecosystem.value}) — `{rng}` — _{src}_")
    return "\n".join(lines)


def _impact_section(assessment: Assessment, notion_url: str | None) -> str:
    aff = len(assessment.affected)
    poss = len(assessment.possibly_affected)
    gaps = len(assessment.caveats)
    lines = [
        "## Impact assessment",
        "",
        f"**Verdict: {assessment.verdict.value}** — assessed {assessment.repos_scanned} "
        f"repos · {aff} affected · {poss} possibly affected · {gaps} could not be assessed.",
    ]
    if notion_url:
        lines += ["", f"[Notion assessment]({notion_url})"]
    hits = assessment.affected + assessment.possibly_affected
    if hits:
        lines += ["", "| Repo | Package | Version | Status |", "| --- | --- | --- | --- |"]
        for f in hits:
            lines.append(f"| {f.repo} | {f.package} | {f.version or '—'} | {f.bucket.value} |")
    return "\n".join(lines)
