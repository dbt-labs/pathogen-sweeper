"""Shared data model for an assessment run.

Kept deliberately small and serializable — these objects flow from the detection
backbone through report rendering into the Notion / Slack / Step-Summary sinks.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Ecosystem(enum.StrEnum):
    PYPI = "pypi"
    NPM = "npm"
    GO = "go"
    CARGO = "cargo"
    RUBYGEMS = "rubygems"
    COMPOSER = "composer"
    NUGET = "nuget"
    MAVEN = "maven"
    GHA = "gha"
    OTHER = "other"


# Map a Package URL (purl) type to our Ecosystem.
PURL_TYPE_TO_ECOSYSTEM = {
    "pypi": Ecosystem.PYPI,
    "npm": Ecosystem.NPM,
    "golang": Ecosystem.GO,
    "go": Ecosystem.GO,
    "cargo": Ecosystem.CARGO,
    "gem": Ecosystem.RUBYGEMS,
    "composer": Ecosystem.COMPOSER,
    "nuget": Ecosystem.NUGET,
    "maven": Ecosystem.MAVEN,
    "githubactions": Ecosystem.GHA,
    "github": Ecosystem.GHA,
}

# Map GHSA/OSV ecosystem labels to our Ecosystem.
GHSA_ECOSYSTEM_TO_ECOSYSTEM = {
    "pip": Ecosystem.PYPI,
    "pypi": Ecosystem.PYPI,
    "npm": Ecosystem.NPM,
    "go": Ecosystem.GO,
    "rust": Ecosystem.CARGO,
    "cargo": Ecosystem.CARGO,
    "rubygems": Ecosystem.RUBYGEMS,
    "composer": Ecosystem.COMPOSER,
    "nuget": Ecosystem.NUGET,
    "maven": Ecosystem.MAVEN,
    "actions": Ecosystem.GHA,
    "githubactions": Ecosystem.GHA,
}


class Bucket(enum.StrEnum):
    AFFECTED = "Affected"
    POSSIBLY_AFFECTED = "Possibly affected"
    NOT_AFFECTED = "Not affected"


class Verdict(enum.StrEnum):
    AFFECTED = "Affected"
    POSSIBLY_AFFECTED = "Possibly affected"
    NOT_AFFECTED = "Not affected"
    INCONCLUSIVE = "Inconclusive"


@dataclass
class ReachabilityPattern:
    """Vulnerable usage pattern extracted from advisory text."""

    description: str  # human-readable explanation of the vulnerable pattern
    patterns: list[str]  # tokens/strings that ALL must appear in a repo (AND logic)


@dataclass
class ReachabilityResult:
    """Code-search result for one repo against the reachability pattern."""

    reachable: bool | None  # True=confirmed, False=not found, None=couldn't determine
    matched_patterns: list[str]
    note: str | None = None


@dataclass
class TargetPackage:
    """One package + affected-version constraint we are hunting for."""

    name: str
    ecosystem: Ecosystem
    affected_range: str | None = None  # e.g. ">=1.23,<2.7.0"; None => all versions
    patched_version: str | None = None


@dataclass
class Advisory:
    """Resolved details for the thing being assessed."""

    label: str  # human label for the run, e.g. "CVE-2026-44431" or "left-pad,colors"
    packages: list[TargetPackage] = field(default_factory=list)
    cve: str | None = None
    ghsa: str | None = None
    summary: str | None = None  # short one-line GHSA summary
    description: str | None = None  # full advisory body, when available (used for reachability)
    source_url: str | None = None
    reachability_pattern: ReachabilityPattern | None = None


@dataclass
class RepoFinding:
    """A single (repo, package) hit and its bucket."""

    repo: str  # "owner/name"
    package: str
    ecosystem: Ecosystem
    bucket: Bucket
    version: str | None = None  # resolved version from the SBOM, if any
    manifest: str | None = None  # manifest/lockfile path if surfaced
    source: str = "dependency-graph"
    reachability: ReachabilityResult | None = None


@dataclass
class CoverageCaveat:
    """Something we could not conclusively assess — surfaced, never hidden."""

    repo: str
    reason: str


@dataclass
class Assessment:
    advisory: Advisory
    findings: list[RepoFinding] = field(default_factory=list)
    caveats: list[CoverageCaveat] = field(default_factory=list)
    repos_scanned: int = 0
    triaged_via: str = "dispatch"  # "dispatch" | "discover" | "manual"
    run_url: str | None = None

    @property
    def affected(self) -> list[RepoFinding]:
        return [f for f in self.findings if f.bucket is Bucket.AFFECTED]

    @property
    def possibly_affected(self) -> list[RepoFinding]:
        return [f for f in self.findings if f.bucket is Bucket.POSSIBLY_AFFECTED]

    @property
    def triage_candidates(self) -> list[RepoFinding]:
        """Affected/possibly-affected findings still worth a human's attention.

        Drops only findings we have positive evidence are safe — i.e. reachability
        ran and came back confirmed-not-reachable (``reachable is False``). Findings
        that are reachable, unknown reachability, or were never assessed (no pattern,
        Bedrock unavailable, search failed → ``reachability is None``) all stay in, so
        a missing reachability signal never silences an alert.
        """
        return [
            f
            for f in self.findings
            if f.bucket in (Bucket.AFFECTED, Bucket.POSSIBLY_AFFECTED)
            and not (f.reachability is not None and f.reachability.reachable is False)
        ]

    @property
    def verdict(self) -> Verdict:
        if self.affected:
            return Verdict.AFFECTED
        if self.possibly_affected:
            return Verdict.POSSIBLY_AFFECTED
        # No hits at all, but unread/disabled repos mean we can't be sure.
        if not self.findings and self.caveats:
            return Verdict.INCONCLUSIVE
        return Verdict.NOT_AFFECTED
