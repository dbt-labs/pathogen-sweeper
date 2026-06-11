"""Detection backbone: enumerate org repos, pull each repo's dependency-graph SBOM,
and bucket every target package into Affected / Possibly affected / Not affected.

Deterministic. No LLM. The only source of truth is GitHub's resolved dependency graph.
"""

from __future__ import annotations

import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

from ssc.config import Settings
from ssc.models import (
    Advisory,
    Assessment,
    Bucket,
    CoverageCaveat,
    Ecosystem,
    RepoFinding,
    TargetPackage,
)
from ssc.versions import normalize_name, parse_purl, version_in_range

API_BASE = "https://api.github.com"

# Retry on rate limits (403/429 — incl. secondary limits) and transient 5xx.
_RETRYABLE = {403, 429, 500, 502, 503}
_MAX_RETRIES = 5


class SbomUnavailable(Exception):
    """Raised when a repo's dependency-graph SBOM cannot be read (→ coverage caveat)."""


class GitHubClient:
    def __init__(
        self,
        token: str,
        *,
        timeout: int = 30,
        max_retries: int = _MAX_RETRIES,
        session: requests.Session | None = None,
        api_base: str = API_BASE,
    ) -> None:
        self.timeout = timeout
        self.max_retries = max_retries
        self.api_base = api_base
        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }
        )

    def _get(self, url: str, *, params: dict | None = None) -> requests.Response:
        """GET with retry/backoff for rate limits and transient 5xx.

        GitHub's *secondary* rate limit returns 429/403 often WITHOUT a Retry-After
        header and with X-RateLimit-Remaining != 0, so we back off on any retryable
        status — not only when the headers say to.
        """
        resp = self.session.get(url, params=params, timeout=self.timeout)
        for attempt in range(self.max_retries):
            if resp.status_code not in _RETRYABLE:
                return resp
            time.sleep(self._backoff(resp, attempt))
            resp = self.session.get(url, params=params, timeout=self.timeout)
        return resp

    @staticmethod
    def _backoff(resp: requests.Response, attempt: int) -> float:
        retry_after = resp.headers.get("Retry-After")
        if retry_after and retry_after.isdigit():
            return min(int(retry_after), 60)
        if resp.status_code in (403, 429):
            # Secondary rate limit: back off hard — 5,10,20,40,60s + jitter.
            return min(5 * 2**attempt, 60) + random.uniform(0, 1)
        # Transient 5xx: shorter backoff — 1,2,4,8,16s + jitter.
        return min(2**attempt, 16) + random.uniform(0, 1)

    def list_repos(self, org: str, *, include_archived: bool = False) -> list[str]:
        """Return non-archived repo names ("owner/name") for the org."""
        repos: list[str] = []
        page = 1
        while True:
            resp = self._get(
                f"{self.api_base}/orgs/{org}/repos",
                params={"per_page": 100, "page": page, "type": "all"},
            )
            resp.raise_for_status()
            batch = resp.json()
            if not batch:
                break
            for r in batch:
                if r.get("archived") and not include_archived:
                    continue
                repos.append(r["full_name"])
            if len(batch) < 100:
                break
            page += 1
        return repos

    def get_sbom_packages(self, full_name: str) -> list[tuple[Ecosystem, str, str | None]]:
        """Fetch + parse a repo's SBOM into (ecosystem, name, version) tuples."""
        url = f"{self.api_base}/repos/{full_name}/dependency-graph/sbom"
        resp = self._get(url)
        if resp.status_code == 404:
            raise SbomUnavailable("dependency graph not available (disabled or no manifests)")
        if resp.status_code == 403:
            raise SbomUnavailable("forbidden (token lacks access or rate-limited)")
        resp.raise_for_status()
        sbom = resp.json().get("sbom", {})
        return parse_sbom_packages(sbom)

    def get_advisories_by_cve(self, cve_id: str) -> list[dict]:
        """Global GHSA advisories matching a CVE id (read-only, org-independent)."""
        resp = self._get(f"{self.api_base}/advisories", params={"cve_id": cve_id})
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        return resp.json()

    def get_advisory(self, ghsa_id: str) -> dict | None:
        resp = self._get(f"{self.api_base}/advisories/{ghsa_id}")
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp.json()

    def search_code(self, repo: str, terms: list[str]) -> int:
        """Count files on a repo's default branch containing ALL terms (implicit AND).

        Space-separated terms are ANDed by GitHub and matched per-file, so the count is
        the number of files where every term co-occurs. Returns the file count, or -1 if
        the search could not be performed (error, 422, or no usable terms). Embedded
        quotes are stripped so an LLM-supplied token cannot break out of the quoted query.
        """
        safe = [t.replace('"', "").strip() for t in terms]
        safe = [t for t in safe if t]
        if not safe:
            return -1
        q = " ".join(f'"{t}"' for t in safe) + f" repo:{repo}"
        resp = self._get(
            f"{self.api_base}/search/code",
            params={"q": q, "per_page": 1},
        )
        if resp.status_code == 422:
            return -1  # unprocessable (empty repo or invalid query)
        if not resp.ok:
            return -1
        return resp.json().get("total_count", -1)

    def list_advisories(
        self,
        *,
        advisory_type: str | None = None,
        ecosystem: str | None = None,
        per_page: int = 100,
    ) -> list[dict]:
        """List global advisories (e.g. type='malware') for discover mode."""
        params: dict = {"per_page": per_page, "sort": "published"}
        if advisory_type:
            params["type"] = advisory_type
        if ecosystem:
            params["ecosystem"] = ecosystem
        resp = self._get(f"{self.api_base}/advisories", params=params)
        resp.raise_for_status()
        return resp.json()


def parse_sbom_packages(sbom: dict) -> list[tuple[Ecosystem, str, str | None]]:
    """Extract (ecosystem, name, version) from an SPDX dependency-graph SBOM.

    Prefers the purl external ref; falls back to name/versionInfo. Skips the root
    "describes" package (the repo itself).
    """
    out: list[tuple[Ecosystem, str, str | None]] = []
    described = set(sbom.get("documentDescribes", []))
    for pkg in sbom.get("packages", []):
        if pkg.get("SPDXID") in described:
            continue
        purl = None
        for ref in pkg.get("externalRefs", []):
            if ref.get("referenceType") == "purl":
                purl = ref.get("referenceLocator")
                break
        parsed = parse_purl(purl) if purl else None
        if parsed:
            eco, name, version = parsed
            if version is None:
                version = _clean_version(pkg.get("versionInfo"))
            out.append((eco, name, version))
            continue
        # No purl: fall back to the raw name (often "ecosystem:name").
        raw = pkg.get("name", "")
        if not raw:
            continue
        eco, name = _split_raw_name(raw)
        out.append((eco, name, _clean_version(pkg.get("versionInfo"))))
    return out


def _clean_version(v: str | None) -> str | None:
    if not v or v.strip().upper() == "NOASSERTION":
        return None
    return v.strip()


def _split_raw_name(raw: str) -> tuple[Ecosystem, str]:
    from ssc.models import GHSA_ECOSYSTEM_TO_ECOSYSTEM

    if ":" in raw:
        prefix, rest = raw.split(":", 1)
        eco = GHSA_ECOSYSTEM_TO_ECOSYSTEM.get(prefix.lower(), Ecosystem.OTHER)
        return eco, rest
    return Ecosystem.OTHER, raw


def _match_repo(
    full_name: str,
    packages: list[tuple[Ecosystem, str, str | None]],
    targets: list[TargetPackage],
) -> list[RepoFinding]:
    """Bucket a single repo's packages against the targets. Best bucket per package wins."""
    # Pre-normalize targets keyed by (ecosystem, normalized-name); OTHER targets match any eco.
    best: dict[tuple[str, str], RepoFinding] = {}
    for eco, name, version in packages:
        norm = normalize_name(name, eco)
        for tgt in targets:
            same_eco = tgt.ecosystem is eco or tgt.ecosystem is Ecosystem.OTHER
            if not same_eco:
                continue
            if normalize_name(tgt.name, eco) != norm:
                continue
            res = version_in_range(version, tgt.affected_range, eco)
            if res is False:
                continue  # confirmed out of range -> not a finding
            bucket = Bucket.AFFECTED if res is True else Bucket.POSSIBLY_AFFECTED
            key = (eco.value, norm)
            prior = best.get(key)
            if prior is None or (
                prior.bucket is Bucket.POSSIBLY_AFFECTED and bucket is Bucket.AFFECTED
            ):
                best[key] = RepoFinding(
                    repo=full_name,
                    package=name,
                    ecosystem=eco,
                    bucket=bucket,
                    version=version,
                )
    return list(best.values())


def detect(
    advisory: Advisory,
    settings: Settings,
    client: GitHubClient,
    *,
    triaged_via: str = "dispatch",
    run_url: str | None = None,
    repos: list[str] | None = None,
) -> Assessment:
    """Run the full org fan-out and return an Assessment."""
    targets = advisory.packages
    assessment = Assessment(advisory=advisory, triaged_via=triaged_via, run_url=run_url)
    if not targets:
        return assessment

    if repos is None:
        repos = client.list_repos(
            settings.github.org, include_archived=settings.github.include_archived
        )
    assessment.repos_scanned = len(repos)
    print(
        f"Enumerated {len(repos)} non-archived repos in {settings.github.org}; "
        f"scanning for {len(targets)} package(s)...",
        flush=True,
    )

    def work(full_name: str) -> tuple[list[RepoFinding], CoverageCaveat | None]:
        try:
            packages = client.get_sbom_packages(full_name)
        except SbomUnavailable as e:
            return [], CoverageCaveat(repo=full_name, reason=str(e))
        except requests.RequestException as e:
            return [], CoverageCaveat(repo=full_name, reason=f"request error: {e}")
        return _match_repo(full_name, packages, targets), None

    done = 0
    with ThreadPoolExecutor(max_workers=settings.github.max_workers) as pool:
        futures = {pool.submit(work, name): name for name in repos}
        for fut in as_completed(futures):
            findings, caveat = fut.result()
            assessment.findings.extend(findings)
            if caveat is not None:
                assessment.caveats.append(caveat)
            done += 1
            if done % 100 == 0 or done == len(repos):
                print(f"Scanned {done}/{len(repos)} repos", flush=True)

    assessment.findings.sort(key=lambda f: (f.bucket is not Bucket.AFFECTED, f.repo))
    print(
        f"Detection complete: {len(assessment.affected)} affected, "
        f"{len(assessment.possibly_affected)} possibly affected, "
        f"{len(assessment.caveats)} unassessed",
        flush=True,
    )
    return assessment
