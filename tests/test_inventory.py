from unittest.mock import patch

import responses

from ssc.config import (
    BedrockConfig,
    DiscoverConfig,
    GitHubConfig,
    NotionConfig,
    Settings,
    SlackConfig,
)
from ssc.inventory import GitHubClient, SbomUnavailable, _match_repo, detect, parse_sbom_packages
from ssc.models import Advisory, Bucket, Ecosystem, TargetPackage

SBOM = {
    "documentDescribes": ["SPDXRef-Root"],
    "packages": [
        {"SPDXID": "SPDXRef-Root", "name": "com.github.example-org/app"},
        {
            "SPDXID": "SPDXRef-1",
            "name": "pip:urllib3",
            "versionInfo": "2.6.3",
            "externalRefs": [
                {"referenceType": "purl", "referenceLocator": "pkg:pypi/urllib3@2.6.3"}
            ],
        },
        {
            "SPDXID": "SPDXRef-2",
            "name": "npm:lodash",
            "versionInfo": "4.17.21",
            "externalRefs": [
                {"referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.21"}
            ],
        },
        {"SPDXID": "SPDXRef-3", "name": "pip:urllib3"},  # declared, no version
    ],
}


def _settings():
    return Settings(
        GitHubConfig(org="example-org", max_workers=4),
        BedrockConfig(),
        NotionConfig(),
        SlackConfig(),
        DiscoverConfig(),
    )


def test_parse_sbom_skips_root_and_keeps_unversioned():
    pkgs = parse_sbom_packages(SBOM)
    assert (Ecosystem.PYPI, "urllib3", "2.6.3") in pkgs
    assert (Ecosystem.PYPI, "urllib3", None) in pkgs
    assert not any(p[1].endswith("app") for p in pkgs)


def test_match_affected_dedupes_to_worst():
    pkgs = parse_sbom_packages(SBOM)
    tgt = [TargetPackage("urllib3", Ecosystem.PYPI, ">=1.23,<2.7.0")]
    findings = _match_repo("o/r", pkgs, tgt)
    assert len(findings) == 1
    assert findings[0].bucket is Bucket.AFFECTED


def test_match_other_ecosystem_matches_any():
    pkgs = parse_sbom_packages(SBOM)
    findings = _match_repo("o/r", pkgs, [TargetPackage("lodash", Ecosystem.OTHER, None)])
    assert findings and findings[0].bucket is Bucket.AFFECTED


def test_possibly_affected_when_unresolved():
    pkgs = [(Ecosystem.PYPI, "foo", None)]
    findings = _match_repo("o/r", pkgs, [TargetPackage("foo", Ecosystem.PYPI, ">=1")])
    assert findings and findings[0].bucket is Bucket.POSSIBLY_AFFECTED


def test_out_of_range_is_not_a_finding():
    pkgs = [(Ecosystem.PYPI, "urllib3", "2.7.0")]
    findings = _match_repo("o/r", pkgs, [TargetPackage("urllib3", Ecosystem.PYPI, ">=1.23,<2.7.0")])
    assert findings == []


class _DummyClient:
    def __init__(self, mapping):
        self.mapping = mapping

    def get_sbom_packages(self, full_name):
        val = self.mapping[full_name]
        if isinstance(val, Exception):
            raise val
        return val


@responses.activate
def test_get_retries_on_rate_limit_then_succeeds():
    url = "https://api.github.com/repos/o/r/dependency-graph/sbom"
    # Secondary-rate-limit 429 (no Retry-After), then a successful SBOM.
    responses.add(responses.GET, url, status=429)
    responses.add(responses.GET, url, json={"sbom": {"packages": []}}, status=200)
    with patch("ssc.inventory.time.sleep"):  # don't actually wait
        pkgs = GitHubClient("t").get_sbom_packages("o/r")
    assert pkgs == []
    assert len(responses.calls) == 2  # retried once


@responses.activate
def test_search_code_builds_and_query_and_strips_quotes():
    url = "https://api.github.com/search/code"
    responses.add(responses.GET, url, json={"total_count": 3}, status=200)
    count = GitHubClient("t").search_code("o/r", ["ProxyManager", 'conn"ection'])
    assert count == 3
    sent = responses.calls[0].request.url
    assert "ProxyManager" in sent
    assert "connection" in sent  # embedded quote stripped
    assert '"' not in sent.split("?", 1)[1].replace("%22", "")  # no raw quotes survive


@responses.activate
def test_search_code_returns_minus_one_on_422():
    url = "https://api.github.com/search/code"
    responses.add(responses.GET, url, status=422)
    assert GitHubClient("t").search_code("o/r", ["X"]) == -1


def test_search_code_no_usable_terms_returns_minus_one():
    # All terms empty/whitespace → no request issued.
    assert GitHubClient("t").search_code("o/r", ["", "  "]) == -1


def test_detect_aggregates_and_records_caveats():
    pkgs = parse_sbom_packages(SBOM)
    client = _DummyClient(
        {"example-org/a": pkgs, "example-org/b": SbomUnavailable("dependency graph disabled")}
    )
    adv = Advisory(label="x", packages=[TargetPackage("urllib3", Ecosystem.PYPI, ">=1.23,<2.7.0")])
    assessment = detect(adv, _settings(), client, repos=["example-org/a", "example-org/b"])
    assert assessment.repos_scanned == 2
    assert len(assessment.affected) == 1
    assert assessment.affected[0].repo == "example-org/a"
    assert len(assessment.caveats) == 1
    assert assessment.caveats[0].repo == "example-org/b"
