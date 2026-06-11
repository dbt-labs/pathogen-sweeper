"""Render an Assessment into markdown (Step Summary / Notion body) and a Slack TLDR."""

from __future__ import annotations

from ssc.models import Assessment, Bucket, ReachabilityResult

_MAX_CAVEAT_SAMPLE = 25


_MAX_CELL_NOTE = 60


def _reachability_cell(result: ReachabilityResult | None) -> str:
    if result is None:
        return "—"
    if result.reachable is True:
        return "Yes"
    if result.reachable is False:
        return "No"
    if not result.note:
        return "Unknown"
    # Sanitize for a markdown table cell: no pipes, bounded length.
    note = result.note.replace("|", "/")
    if len(note) > _MAX_CELL_NOTE:
        note = note[: _MAX_CELL_NOTE - 1] + "…"
    return f"Unknown ({note})"


def render_markdown(assessment: Assessment, writeup: str | None = None) -> str:
    adv = assessment.advisory
    lines: list[str] = []

    lines.append(f"# Supply-chain impact: {adv.label} — {assessment.verdict.value}")
    lines.append("")

    # Vulnerability
    lines.append("## Vulnerability")
    if adv.cve:
        lines.append(f"- **CVE:** {adv.cve}")
    if adv.ghsa:
        lines.append(f"- **GHSA:** {adv.ghsa}")
    if adv.packages:
        for p in adv.packages:
            rng = p.affected_range or "all versions"
            patched = f" · patched: {p.patched_version}" if p.patched_version else ""
            lines.append(
                f"- **Package:** `{p.name}` ({p.ecosystem.value}) "
                f"— affected: `{rng}`{patched}"
            )
    if adv.summary:
        lines.append(f"- **Summary:** {adv.summary}")
    if adv.source_url:
        lines.append(f"- **Source:** {adv.source_url}")
    lines.append("")

    # Verdict
    lines.append("## Verdict")
    lines.append(f"**{assessment.verdict.value}**")
    lines.append("")
    if writeup:
        lines.append(writeup)
        lines.append("")
    lines.append(
        f"Scanned **{assessment.repos_scanned}** repos · "
        f"**{len(assessment.affected)}** affected · "
        f"**{len(assessment.possibly_affected)}** possibly affected · "
        f"**{len(assessment.caveats)}** could not be assessed."
    )
    lines.append("")

    # Reachability section (only when patterns were extracted)
    rp = assessment.advisory.reachability_pattern
    if rp is not None:
        c = counts(assessment)
        lines.append("## Reachability")
        lines.append(f"**Pattern:** {rp.description}")
        pattern_list = ", ".join(f"`{p}`" for p in rp.patterns)
        lines.append(f"_Searched for: {pattern_list} (all must appear)_")
        lines.append("")
        lines.append(
            f"**{c['reachable_repos']}** confirmed code-reachable · "
            f"**{c['not_reachable_repos']}** not code-reachable (lower urgency) · "
            f"**{c['unknown_reachability_repos']}** unknown"
        )
        lines.append("")

    # Hit table
    hits = assessment.affected + assessment.possibly_affected
    if hits:
        lines.append("## Impacted repos")
        lines.append("")
        show_reachability = rp is not None
        if show_reachability:
            lines.append("| Repo | Package | Version | Status | Reachable |")
            lines.append("| --- | --- | --- | --- | --- |")
        else:
            lines.append("| Repo | Package | Version | Status |")
            lines.append("| --- | --- | --- | --- |")
        for f in hits:
            ver = f.version or "—"
            if show_reachability:
                reach_col = _reachability_cell(f.reachability)
                lines.append(f"| {f.repo} | {f.package} | {ver} | {f.bucket.value} | {reach_col} |")
            else:
                lines.append(f"| {f.repo} | {f.package} | {ver} | {f.bucket.value} |")
        lines.append("")

    # Coverage
    lines.append("## Coverage / Scope")
    if assessment.caveats:
        lines.append(
            f"{len(assessment.caveats)} repo(s) could not be assessed "
            "(dependency graph disabled/empty, or access error):"
        )
        lines.append("")
        lines.append("| Repo | Reason |")
        lines.append("| --- | --- |")
        for c in assessment.caveats[:_MAX_CAVEAT_SAMPLE]:
            lines.append(f"| {c.repo} | {c.reason} |")
        if len(assessment.caveats) > _MAX_CAVEAT_SAMPLE:
            lines.append(f"| … | +{len(assessment.caveats) - _MAX_CAVEAT_SAMPLE} more |")
    else:
        lines.append("All scanned repos returned a dependency graph. None unassessed.")
    lines.append("")
    if assessment.advisory.reachability_pattern is not None:
        lines.append(
            "_Detection source: GitHub dependency-graph SBOM + GitHub Code Search reachability. "
            "Unpinned/no-lockfile deps are reported as **Possibly affected**. "
            "Reachability is a file-level heuristic (searchable tokens must co-occur in one "
            "file; not call-path analysis). Punctuated tokens that the code index cannot "
            "match are reported as unknown, never as not-reachable._"
        )
    else:
        lines.append(
            "_Detection source: GitHub dependency-graph SBOM. "
            "Unpinned/no-lockfile deps are reported as **Possibly affected**. "
            "No reachability/code-path analysis is performed._"
        )
    if assessment.run_url:
        lines.append("")
        lines.append(f"[GitHub Actions run]({assessment.run_url})")
    return "\n".join(lines)


def _slack_title(label: str) -> str:
    """Slack mrkdwn title for the impact line.

    A bold span (``*…*``) can't contain an auto-linked URL — Slack auto-links
    the URL and renders the surrounding asterisks literally — so when the label
    is a URL we keep it outside the bold and render it as a proper link.
    """
    if label.startswith(("http://", "https://")):
        return f"*Supply-chain impact —* <{label}|{label}>"
    return f"*Supply-chain impact — {label}*"


def tldr(assessment: Assessment) -> str:
    adv = assessment.advisory
    base = (
        f":mag: {_slack_title(adv.label)}\n"
        f"Verdict: *{assessment.verdict.value}*\n"
        f"Scanned {assessment.repos_scanned} repos · "
        f"{len(assessment.affected)} affected · "
        f"{len(assessment.possibly_affected)} possibly affected · "
        f"{len(assessment.caveats)} unassessed"
    )
    if adv.reachability_pattern is not None:
        c = counts(assessment)
        reach_line = (
            f"Reachability: {c['reachable_repos']} confirmed · "
            f"{c['not_reachable_repos']} not code-reachable · "
            f"{c['unknown_reachability_repos']} unknown"
        )
        return f"{base}\n{reach_line}"
    return base


def counts(assessment: Assessment) -> dict[str, int]:
    hits = assessment.affected + assessment.possibly_affected
    return {
        "hit_repos": len({f.repo for f in assessment.findings}),
        "affected_repos": len({f.repo for f in assessment.affected}),
        "possibly_affected_repos": len(
            {f.repo for f in assessment.findings if f.bucket is Bucket.POSSIBLY_AFFECTED}
        ),
        "reachable_repos": len(
            {f.repo for f in hits if f.reachability and f.reachability.reachable is True}
        ),
        "not_reachable_repos": len(
            {f.repo for f in hits if f.reachability and f.reachability.reachable is False}
        ),
        "unknown_reachability_repos": len(
            {f.repo for f in hits if f.reachability and f.reachability.reachable is None}
        ),
    }
