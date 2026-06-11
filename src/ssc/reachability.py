"""Reachability assessment: search affected repos for vulnerable usage patterns.

For CVEs where exploitation requires a specific code pattern (e.g. using a particular
class + method + argument combination), this module searches each SBOM-affected repo
via the GitHub Code Search API to confirm whether the pattern's tokens co-occur in a
single file.

The assessment is a file-level heuristic (all searchable tokens must appear together in
one file — not call-path analysis). Two deliberate biases keep it honest as a security
signal:
  - Only tokens the code-search index can reliably match (plain identifiers) drive a
    "not reachable" verdict. Punctuated tokens (e.g. `assert_same_host=False`) are not
    reliably indexed, so their apparent absence is treated as inconclusive, never as a
    confident "no".
  - When searchable tokens co-occur but some required tokens couldn't be verified, the
    verdict is "unknown" rather than "reachable".
"""

from __future__ import annotations

import re
import time

from ssc.config import Settings
from ssc.inventory import GitHubClient
from ssc.models import Advisory, Assessment, Bucket, ReachabilityResult

# GitHub Code Search rate limit: ~30 req/min for app tokens. We make one request per
# repo, so sleeping between repos keeps us under the limit.
_SEARCH_DELAY_SECS = 2.1  # ~28 req/min, leaves headroom
# GitHub code search caps the number of ANDed terms in a query.
_MAX_AND_TERMS = 5
# A token the legacy code-search index can reliably match: a single word-boundary
# identifier. Tokens containing punctuation/operators (=, ., (, whitespace, …) are not
# reliably indexed, so a zero result for them cannot be trusted to mean "absent".
_SEARCHABLE = re.compile(r"^[A-Za-z0-9_]+$")


def _is_searchable(token: str) -> bool:
    return bool(_SEARCHABLE.match(token.strip()))


def _candidates(assessment: Assessment) -> list:
    return [
        f for f in assessment.findings
        if f.bucket in (Bucket.AFFECTED, Bucket.POSSIBLY_AFFECTED)
    ]


def assess(
    advisory: Advisory, assessment: Assessment, client: GitHubClient, settings: Settings
) -> None:
    """Extract a reachability pattern (Bedrock) and assess it against affected repos.

    Gated on there being at least one affected/possibly-affected finding, so a clean
    advisory (no org impact) never pays for a Bedrock call. Degrades gracefully: any
    failure logs a warning and leaves reachability unset. This is the single entry point
    used by both `run` (dispatch) and `discover`.
    """
    if not _candidates(assessment):
        return
    try:
        from ssc import bedrock  # lazy: keeps Bedrock optional

        advisory.reachability_pattern = bedrock.extract_reachability(advisory, settings=settings)
    except Exception as e:  # noqa: BLE001
        print(f"[warn] reachability extraction skipped (Bedrock unavailable?): {e}")
        return
    if not advisory.reachability_pattern:
        print(
            "[reachability] No specific usage pattern required — skipping code search.",
            flush=True,
        )
        return
    print(f"[reachability] Pattern: {advisory.reachability_pattern.description}", flush=True)
    assess_reachability(assessment, client)


def assess_reachability(assessment: Assessment, client: GitHubClient) -> None:
    """Mutate findings in-place: search each affected repo for the vulnerable pattern.

    Only runs on AFFECTED and POSSIBLY_AFFECTED findings. NOT_AFFECTED findings are
    skipped — if the package version is confirmed out of range, reachability is moot.
    Idempotent: safe to call multiple times (overwrites prior results).
    """
    pattern = assessment.advisory.reachability_pattern
    if not pattern or not pattern.patterns:
        return
    candidates = _candidates(assessment)
    if not candidates:
        return

    searchable = [p for p in pattern.patterns if _is_searchable(p)]
    unsearchable = [p for p in pattern.patterns if not _is_searchable(p)]
    query_terms = searchable[:_MAX_AND_TERMS]
    # Tokens we cannot verify with code search: punctuated ones + any beyond the AND cap.
    unverifiable = unsearchable + searchable[_MAX_AND_TERMS:]

    print(
        f"[reachability] Checking {len(candidates)} repo(s); "
        f"searchable={query_terms} unverifiable={unverifiable}",
        flush=True,
    )

    for i, finding in enumerate(candidates):
        if i > 0:
            time.sleep(_SEARCH_DELAY_SECS)
        finding.reachability = _assess_one(client, finding.repo, query_terms, unverifiable)
        if finding.reachability.reachable is True:
            label = "reachable"
        elif finding.reachability.reachable is False:
            label = "not reachable"
        else:
            label = "unknown"
        print(f"[reachability]   {finding.repo}: {label}", flush=True)


def _assess_one(
    client: GitHubClient, repo: str, query_terms: list[str], unverifiable: list[str]
) -> ReachabilityResult:
    """Determine reachability for one repo via a single file-level AND query."""
    if not query_terms:
        # Nothing the index can reliably match (pattern is punctuation-only).
        return ReachabilityResult(
            reachable=None,
            matched_patterns=[],
            note="no searchable tokens (pattern is punctuation-only)",
        )

    count = client.search_code(repo, query_terms)
    if count < 0:
        return ReachabilityResult(reachable=None, matched_patterns=[], note="code search failed")
    if count == 0:
        # Required searchable tokens do not co-occur in any file. Since they are required
        # (AND), absence of this subset means the full pattern cannot be present → not
        # reachable. Sound even when unverifiable tokens exist.
        return ReachabilityResult(reachable=False, matched_patterns=[], note=None)
    # Searchable tokens co-occur in >=1 file.
    if unverifiable:
        return ReachabilityResult(
            reachable=None,
            matched_patterns=query_terms,
            note=f"tokens co-occur but could not verify: {', '.join(unverifiable)}",
        )
    return ReachabilityResult(reachable=True, matched_patterns=query_terms, note=None)
