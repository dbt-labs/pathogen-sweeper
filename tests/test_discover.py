import json
from urllib.parse import parse_qs, urlparse

import responses

from ssc.discover import (
    _dedupe,
    _impact_section,
    _packages_section,
    _process_cisa_kev,
    _process_github_advisories,
    _sources_section,
)
from ssc.inventory import GitHubClient
from ssc.models import (
    Advisory,
    Assessment,
    Bucket,
    Ecosystem,
    RepoFinding,
    TargetPackage,
)
from ssc.sinks import notion

KEV_URL = "https://kev.example/kev.json"


def test_dedupe():
    pkgs = [
        TargetPackage("foo", Ecosystem.PYPI, ">=1,<2"),
        TargetPackage("foo", Ecosystem.PYPI, ">=1,<2"),  # dup
        TargetPackage("foo", Ecosystem.NPM, ">=1,<2"),  # different ecosystem
    ]
    assert len(_dedupe(pkgs)) == 2


@responses.activate
def test_kev_first_run_seeds_without_resolving():
    responses.add(
        responses.GET,
        KEV_URL,
        json={"vulnerabilities": [
            {"cveID": "CVE-2026-1", "dateAdded": "2026-05-01"},
            {"cveID": "CVE-2026-2", "dateAdded": "2026-05-09"},
        ]},
        status=200,
    )
    # No /advisories mock registered: if it tried to resolve, the call would error.
    res = _process_cisa_kev({"url": KEV_URL}, GitHubClient("t"), watermark=None)
    assert res.packages == []
    assert res.watermark == "2026-05-09"  # seeded to the max dateAdded
    assert res.status == "seeded"
    assert res.new_items == 0


@responses.activate
def test_kev_incremental_resolves_only_newer():
    responses.add(
        responses.GET,
        KEV_URL,
        json={"vulnerabilities": [
            {"cveID": "CVE-2026-1", "dateAdded": "2026-05-01"},  # == watermark, skipped
            {"cveID": "CVE-2026-2", "dateAdded": "2026-05-09"},  # newer, resolved
        ]},
        status=200,
    )

    def advisory_cb(request):
        cve = parse_qs(urlparse(request.url).query).get("cve_id", [""])[0]
        if cve == "CVE-2026-2":
            return (200, {}, json.dumps([{
                "ghsa_id": "GHSA-z", "cve_id": "CVE-2026-2",
                "vulnerabilities": [{
                    "package": {"name": "foo", "ecosystem": "pip"},
                    "vulnerable_version_range": ">= 1.0, < 2.0",
                }],
            }]))
        return (200, {}, json.dumps([]))

    responses.add_callback(
        responses.GET, "https://api.github.com/advisories", callback=advisory_cb
    )
    res = _process_cisa_kev({"url": KEV_URL}, GitHubClient("t"), watermark="2026-05-01")
    assert {p.name for p in res.packages} == {"foo"}
    assert res.watermark == "2026-05-09"
    assert res.new_items == 1
    assert res.status == "processed"


@responses.activate
def test_github_advisories_incremental():
    responses.add(
        responses.GET,
        "https://api.github.com/advisories",
        json=[
            {"ghsa_id": "GHSA-new", "published_at": "2026-05-05T00:00:00Z",
             "vulnerabilities": [{"package": {"name": "evilpkg", "ecosystem": "npm"}}]},
            {"ghsa_id": "GHSA-old", "published_at": "2026-04-01T00:00:00Z",
             "vulnerabilities": [{"package": {"name": "oldpkg", "ecosystem": "npm"}}]},
        ],
        status=200,
    )
    res = _process_github_advisories(
        {"ecosystems": ["npm"]}, GitHubClient("t"), watermark="2026-05-01T00:00:00Z"
    )
    assert {p.name for p in res.packages} == {"evilpkg"}
    assert res.watermark == "2026-05-05T00:00:00Z"
    assert res.new_items == 1
    assert res.status == "processed"


@responses.activate
def test_notion_state_roundtrip():
    pid = "page123"
    page = {"properties": {"State": {"rich_text": [{"plain_text": '{"cisa-kev":"2026-05-09"}'}]}}}
    responses.add(
        responses.GET,
        f"https://api.notion.com/v1/pages/{pid}",
        json=page,
        status=200,
    )
    assert notion.get_state("tok", pid) == {"cisa-kev": "2026-05-09"}

    responses.add(responses.PATCH, f"https://api.notion.com/v1/pages/{pid}", json={}, status=200)
    notion.set_state("tok", pid, {"cisa-kev": "2026-05-10"})  # should not raise
    body = json.loads(responses.calls[-1].request.body)
    assert "State" in body["properties"]


def test_summary_sections_render():
    entries = [
        {"name": "cisa-kev", "kind": "cisa_kev", "status": "processed",
         "before": "2026-06-01", "after": "2026-06-03", "new_items": 2, "pkgs": 1},
        {"name": "thehackernews", "kind": "rss", "status": "skipped: bedrock-unavailable",
         "before": "2026-06-01", "after": "2026-06-01", "new_items": 3, "pkgs": 0},
    ]
    src_md = _sources_section(entries)
    assert "## Sources looked at" in src_md
    assert "cisa-kev" in src_md and "skipped: bedrock-unavailable" in src_md
    assert "2026-06-01 → 2026-06-03" in src_md

    pkgs = [TargetPackage("evilpkg", Ecosystem.NPM, "==1.2.3")]
    pkg_md = _packages_section(pkgs, {("npm", "evilpkg", "==1.2.3"): "github-malware-advisories"})
    assert "New compromised packages (1)" in pkg_md
    assert "`evilpkg`" in pkg_md and "github-malware-advisories" in pkg_md

    adv = Advisory(label="threat-sweep", packages=pkgs)
    a = Assessment(advisory=adv, triaged_via="discover", repos_scanned=982)
    a.findings = [RepoFinding("example-org/x", "evilpkg", Ecosystem.NPM, Bucket.AFFECTED, "1.2.3")]
    imp_md = _impact_section(a, "https://notion/x")
    assert "## Impact assessment" in imp_md
    assert "Verdict: Affected" in imp_md
    assert "example-org/x" in imp_md
    assert "https://notion/x" in imp_md
