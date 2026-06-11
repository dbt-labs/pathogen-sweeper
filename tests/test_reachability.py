"""Tests for the reachability assessment module."""

from unittest.mock import MagicMock, patch

from ssc.models import (
    Advisory,
    Assessment,
    Bucket,
    Ecosystem,
    ReachabilityPattern,
    RepoFinding,
    TargetPackage,
)
from ssc.reachability import assess, assess_reachability


def _assessment_with_pattern(
    pattern: ReachabilityPattern | None, findings: list[RepoFinding]
) -> Assessment:
    adv = Advisory(
        label="CVE-2026-44431",
        cve="CVE-2026-44431",
        packages=[TargetPackage("urllib3", Ecosystem.PYPI, ">=1.23,<2.7.0")],
        reachability_pattern=pattern,
    )
    a = Assessment(advisory=adv, repos_scanned=3)
    a.findings = findings
    return a


def _affected(repo: str) -> RepoFinding:
    return RepoFinding(repo, "urllib3", Ecosystem.PYPI, Bucket.AFFECTED, "2.6.3")


def _possibly(repo: str) -> RepoFinding:
    return RepoFinding(repo, "urllib3", Ecosystem.PYPI, Bucket.POSSIBLY_AFFECTED)


def _client(count: int) -> MagicMock:
    """Mock GitHubClient whose single AND search_code() returns `count` for any repo."""
    client = MagicMock()
    client.search_code.return_value = count
    return client


# ── verdict logic: single file-level AND query ───────────────────────────────────

def test_all_searchable_cooccur_marks_reachable():
    pattern = ReachabilityPattern("co-occur", ["ProxyManager", "connection_from_url"])
    finding = _affected("org/repo-a")
    assessment = _assessment_with_pattern(pattern, [finding])
    client = _client(1)

    assess_reachability(assessment, client)

    r = finding.reachability
    assert r is not None
    assert r.reachable is True
    assert r.matched_patterns == ["ProxyManager", "connection_from_url"]
    assert r.note is None
    # One AND query for the repo, carrying both searchable terms.
    client.search_code.assert_called_once_with(
        "org/repo-a", ["ProxyManager", "connection_from_url"]
    )


def test_no_cooccurrence_marks_not_reachable():
    pattern = ReachabilityPattern("co-occur", ["ProxyManager", "connection_from_url"])
    finding = _affected("org/repo-b")
    assessment = _assessment_with_pattern(pattern, [finding])
    client = _client(0)

    assess_reachability(assessment, client)

    assert finding.reachability.reachable is False


def test_search_error_marks_unknown():
    pattern = ReachabilityPattern("pattern", ["ProxyManager"])
    finding = _affected("org/repo-c")
    assessment = _assessment_with_pattern(pattern, [finding])
    client = _client(-1)

    assess_reachability(assessment, client)

    r = finding.reachability
    assert r.reachable is None
    assert r.note == "code search failed"


# ── punctuated tokens must never drive a confident "not reachable" (#1) ──────────

def test_only_punctuated_tokens_marks_unknown_never_false():
    """A punctuation-only pattern can't be searched → unknown, and never queries the API."""
    pattern = ReachabilityPattern("arg only", ["assert_same_host=False"])
    finding = _affected("org/repo-d")
    assessment = _assessment_with_pattern(pattern, [finding])
    client = MagicMock()

    assess_reachability(assessment, client)

    assert finding.reachability.reachable is None
    assert "punctuation-only" in finding.reachability.note
    client.search_code.assert_not_called()


def test_punctuated_token_excluded_from_query_and_yields_unknown_when_cooccur():
    pattern = ReachabilityPattern(
        "all three", ["ProxyManager", "connection_from_url", "assert_same_host=False"]
    )
    finding = _affected("org/repo-e")
    assessment = _assessment_with_pattern(pattern, [finding])
    client = _client(1)

    assess_reachability(assessment, client)

    # Only the two searchable identifiers are queried; the punctuated token is excluded.
    client.search_code.assert_called_once_with(
        "org/repo-e", ["ProxyManager", "connection_from_url"]
    )
    r = finding.reachability
    assert r.reachable is None
    assert "assert_same_host=False" in r.note


def test_punctuated_token_does_not_block_not_reachable_verdict():
    """When searchable identifiers are absent, verdict is False regardless of punctuated tokens."""
    pattern = ReachabilityPattern(
        "all three", ["ProxyManager", "connection_from_url", "assert_same_host=False"]
    )
    finding = _affected("org/repo-f")
    assessment = _assessment_with_pattern(pattern, [finding])
    client = _client(0)  # searchable subset does not co-occur

    assess_reachability(assessment, client)

    assert finding.reachability.reachable is False


# ── AND-term cap (#2 caveat) ─────────────────────────────────────────────────────

def test_too_many_terms_are_capped_and_extras_unverifiable():
    terms = [f"Token{i}" for i in range(7)]
    pattern = ReachabilityPattern("many", terms)
    finding = _affected("org/repo-g")
    assessment = _assessment_with_pattern(pattern, [finding])
    client = _client(1)

    assess_reachability(assessment, client)

    # Only the first 5 terms go into the query.
    called_terms = client.search_code.call_args[0][1]
    assert called_terms == terms[:5]
    r = finding.reachability
    assert r.reachable is None  # extras couldn't be verified
    assert "Token5" in r.note and "Token6" in r.note


# ── scope: only AFFECTED and POSSIBLY_AFFECTED are checked ───────────────────────

def test_only_affected_findings_are_checked():
    pattern = ReachabilityPattern("pattern", ["Token"])
    affected = _affected("org/hit")
    not_affected = RepoFinding("org/clean", "urllib3", Ecosystem.PYPI, Bucket.NOT_AFFECTED, "2.8.0")
    assessment = _assessment_with_pattern(pattern, [affected, not_affected])
    client = _client(1)

    assess_reachability(assessment, client)

    assert affected.reachability is not None
    assert not_affected.reachability is None


def test_possibly_affected_findings_are_checked():
    pattern = ReachabilityPattern("pattern", ["Token"])
    possibly = _possibly("org/repo-p")
    assessment = _assessment_with_pattern(pattern, [possibly])
    client = _client(1)

    assess_reachability(assessment, client)

    assert possibly.reachability.reachable is True


# ── no-op cases ───────────────────────────────────────────────────────────────

def test_no_pattern_skips_search():
    assessment = _assessment_with_pattern(None, [_affected("org/repo")])
    client = MagicMock()

    assess_reachability(assessment, client)

    client.search_code.assert_not_called()
    assert assessment.findings[0].reachability is None


def test_no_affected_findings_skips_search():
    pattern = ReachabilityPattern("pattern", ["Token"])
    assessment = _assessment_with_pattern(pattern, [])
    client = MagicMock()

    assess_reachability(assessment, client)

    client.search_code.assert_not_called()


# ── multi-repo ─────────────────────────────────────────────────────────────────

def test_multiple_repos_each_assessed_independently():
    pattern = ReachabilityPattern("pattern", ["TokenA"])
    repo_yes = _affected("org/has-it")
    repo_no = _affected("org/lacks-it")
    client = MagicMock()
    client.search_code.side_effect = lambda repo, terms: 1 if repo == "org/has-it" else 0
    assessment = _assessment_with_pattern(pattern, [repo_yes, repo_no])

    with patch("ssc.reachability.time.sleep"):  # skip the rate-limit delay
        assess_reachability(assessment, client)

    assert repo_yes.reachability.reachable is True
    assert repo_no.reachability.reachable is False


# ── assess() orchestrator: Bedrock gating (#5) ──────────────────────────────────

def test_assess_skips_bedrock_when_no_candidates():
    assessment = _assessment_with_pattern(None, [])  # no findings → no candidates
    client = MagicMock()

    with patch("ssc.bedrock.extract_reachability") as extract:
        assess(assessment.advisory, assessment, client, MagicMock())

    extract.assert_not_called()
    client.search_code.assert_not_called()


def test_assess_runs_extraction_and_search_when_candidates():
    assessment = _assessment_with_pattern(None, [_affected("org/repo")])
    client = _client(1)
    pattern = ReachabilityPattern("p", ["Token"])

    with patch("ssc.bedrock.extract_reachability", return_value=pattern) as extract:
        assess(assessment.advisory, assessment, client, MagicMock())

    extract.assert_called_once()
    assert assessment.advisory.reachability_pattern is pattern
    assert assessment.findings[0].reachability.reachable is True


def test_assess_skips_search_when_no_pattern():
    assessment = _assessment_with_pattern(None, [_affected("org/repo")])
    client = MagicMock()

    with patch("ssc.bedrock.extract_reachability", return_value=None):
        assess(assessment.advisory, assessment, client, MagicMock())

    client.search_code.assert_not_called()
    assert assessment.findings[0].reachability is None


def test_assess_degrades_gracefully_on_bedrock_error():
    assessment = _assessment_with_pattern(None, [_affected("org/repo")])
    client = MagicMock()

    with patch("ssc.bedrock.extract_reachability", side_effect=RuntimeError("boom")):
        assess(assessment.advisory, assessment, client, MagicMock())

    client.search_code.assert_not_called()
    assert assessment.findings[0].reachability is None
