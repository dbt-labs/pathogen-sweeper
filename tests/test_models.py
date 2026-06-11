"""Tests for the shared data model — focused on the on-call ping gate."""

from ssc.models import (
    Advisory,
    Assessment,
    Bucket,
    Ecosystem,
    ReachabilityResult,
    RepoFinding,
)


def _finding(repo: str, bucket: Bucket, reachable: bool | None = "unset") -> RepoFinding:
    f = RepoFinding(repo, "urllib3", Ecosystem.PYPI, bucket)
    if reachable != "unset":
        f.reachability = ReachabilityResult(reachable=reachable, matched_patterns=[])
    return f


def _assessment(*findings: RepoFinding) -> Assessment:
    a = Assessment(advisory=Advisory(label="CVE-2026-44431"))
    a.findings = list(findings)
    return a


def test_not_affected_findings_never_a_candidate():
    a = _assessment(_finding("o/clean", Bucket.NOT_AFFECTED))
    assert a.triage_candidates == []


def test_reachable_finding_is_a_candidate():
    f = _finding("o/r", Bucket.AFFECTED, reachable=True)
    assert _assessment(f).triage_candidates == [f]


def test_unknown_reachability_is_a_candidate():
    f = _finding("o/u", Bucket.POSSIBLY_AFFECTED, reachable=None)
    assert _assessment(f).triage_candidates == [f]


def test_unassessed_reachability_is_a_candidate():
    # reachability never ran (no pattern / Bedrock down / search failed) -> still ping.
    f = _finding("o/n", Bucket.AFFECTED)  # reachability attr stays None
    assert f.reachability is None
    assert _assessment(f).triage_candidates == [f]


def test_confirmed_not_reachable_is_excluded():
    f = _finding("o/safe", Bucket.AFFECTED, reachable=False)
    assert _assessment(f).triage_candidates == []


def test_all_not_reachable_silences_but_one_reachable_still_pings():
    safe1 = _finding("o/safe1", Bucket.AFFECTED, reachable=False)
    safe2 = _finding("o/safe2", Bucket.POSSIBLY_AFFECTED, reachable=False)
    # The repro from the Slack report: every affected repo confirmed not reachable.
    assert _assessment(safe1, safe2).triage_candidates == []

    live = _finding("o/live", Bucket.AFFECTED, reachable=True)
    assert _assessment(safe1, safe2, live).triage_candidates == [live]
