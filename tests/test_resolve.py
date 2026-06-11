import responses

from ssc.inventory import GitHubClient
from ssc.models import Ecosystem
from ssc.resolve import normalize_range, packages_from_advisory, resolve_cve


def test_normalize_range():
    assert normalize_range(">= 1.23, < 2.7.0") == ">=1.23,<2.7.0"
    assert normalize_range("= 1.2") == "==1.2"
    assert normalize_range(None) is None


def test_packages_from_advisory():
    adv = {
        "vulnerabilities": [
            {
                "package": {"name": "urllib3", "ecosystem": "pip"},
                "vulnerable_version_range": ">= 1.23, < 2.7.0",
                "first_patched_version": {"identifier": "2.7.0"},
            }
        ]
    }
    pkgs = packages_from_advisory(adv)
    assert pkgs[0].name == "urllib3"
    assert pkgs[0].ecosystem is Ecosystem.PYPI
    assert pkgs[0].affected_range == ">=1.23,<2.7.0"
    assert pkgs[0].patched_version == "2.7.0"


@responses.activate
def test_resolve_cve():
    responses.add(
        responses.GET,
        "https://api.github.com/advisories",
        json=[
            {
                "ghsa_id": "GHSA-qccp-gfcp-xxvc",
                "cve_id": "CVE-2026-44431",
                "summary": "urllib3 header leak",
                "html_url": "https://github.com/advisories/GHSA-qccp-gfcp-xxvc",
                "vulnerabilities": [
                    {
                        "package": {"name": "urllib3", "ecosystem": "pip"},
                        "vulnerable_version_range": ">= 1.23, < 2.7.0",
                        "first_patched_version": "2.7.0",  # plain-string form
                    }
                ],
            }
        ],
        status=200,
    )
    client = GitHubClient("token")
    adv = resolve_cve("CVE-2026-44431", client)
    assert adv.cve == "CVE-2026-44431"
    assert adv.ghsa == "GHSA-qccp-gfcp-xxvc"
    assert len(adv.packages) == 1
    assert adv.packages[0].affected_range == ">=1.23,<2.7.0"
    assert adv.packages[0].patched_version == "2.7.0"


@responses.activate
def test_resolve_cve_no_ghsa_data():
    responses.add(responses.GET, "https://api.github.com/advisories", json=[], status=200)
    adv = resolve_cve("CVE-1999-0001", GitHubClient("token"))
    assert adv.packages == []
    assert adv.cve == "CVE-1999-0001"
