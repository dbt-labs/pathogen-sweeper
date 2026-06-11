from ssc import report
from ssc.models import (
    Advisory,
    Assessment,
    Bucket,
    CoverageCaveat,
    Ecosystem,
    RepoFinding,
    TargetPackage,
    Verdict,
)


def _assessment(findings=(), caveats=()):
    adv = Advisory(
        label="CVE-2026-44431",
        cve="CVE-2026-44431",
        packages=[TargetPackage("urllib3", Ecosystem.PYPI, ">=1.23,<2.7.0", "2.7.0")],
    )
    a = Assessment(advisory=adv, repos_scanned=10)
    a.findings = list(findings)
    a.caveats = list(caveats)
    return a


def test_verdict_logic():
    assert _assessment().verdict is Verdict.NOT_AFFECTED
    assert _assessment(caveats=[CoverageCaveat("r", "x")]).verdict is Verdict.INCONCLUSIVE
    possibly = RepoFinding("r", "urllib3", Ecosystem.PYPI, Bucket.POSSIBLY_AFFECTED)
    assert _assessment(findings=[possibly]).verdict is Verdict.POSSIBLY_AFFECTED
    affected = RepoFinding("r", "urllib3", Ecosystem.PYPI, Bucket.AFFECTED, "2.6.3")
    assert _assessment(findings=[affected]).verdict is Verdict.AFFECTED


def test_render_markdown_sections():
    affected = RepoFinding("example-org/app", "urllib3", Ecosystem.PYPI, Bucket.AFFECTED, "2.6.3")
    a = _assessment(findings=[affected])
    md = report.render_markdown(a, "Bump to 2.7.0.")
    assert "## Vulnerability" in md
    assert "## Verdict" in md
    assert "## Impacted repos" in md
    assert "example-org/app" in md
    assert "## Coverage / Scope" in md
    assert "Bump to 2.7.0." in md


def test_tldr_bolds_non_url_label():
    tldr = report.tldr(_assessment())
    assert ":mag: *Supply-chain impact — CVE-2026-44431*" in tldr


def test_tldr_links_url_label_outside_bold():
    a = _assessment()
    url = "https://socket.dev/blog/axios-npm-package-compromised"
    a.advisory.label = url
    tldr = report.tldr(a)
    # The URL must stay outside the bold span (a bold span can't contain an
    # auto-linked URL in Slack mrkdwn) and render as a proper Slack link.
    assert f"*Supply-chain impact —* <{url}|{url}>" in tldr
    assert f"*Supply-chain impact — {url}*" not in tldr


def test_counts():
    findings = [
        RepoFinding("a", "urllib3", Ecosystem.PYPI, Bucket.AFFECTED, "2.6.3"),
        RepoFinding("b", "urllib3", Ecosystem.PYPI, Bucket.POSSIBLY_AFFECTED),
    ]
    c = report.counts(_assessment(findings=findings))
    assert c == {
        "hit_repos": 2,
        "affected_repos": 1,
        "possibly_affected_repos": 1,
        "reachable_repos": 0,
        "not_reachable_repos": 0,
        "unknown_reachability_repos": 0,
    }
