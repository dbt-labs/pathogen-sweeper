"""Thin Amazon Bedrock (Claude) wrapper — the only place the LLM is used.

Three call sites, all bounded:
  - extract_advisory()    : freeform advisory URL/text -> structured Advisory
  - extract_compromised() : threat-intel text -> list[TargetPackage]
  - writeup()             : Assessment -> human-readable prose

Detection/version-matching never calls this module. If Bedrock isn't configured
(no AWS creds), these raise BedrockUnavailable so callers can degrade gracefully.
"""

from __future__ import annotations

import json
import re

from ssc.config import Settings
from ssc.models import (
    GHSA_ECOSYSTEM_TO_ECOSYSTEM,
    Advisory,
    Assessment,
    Ecosystem,
    ReachabilityPattern,
    TargetPackage,
)

# Cap page text handed to the model to keep token usage bounded.
_MAX_INPUT_CHARS = 24000


class BedrockUnavailable(Exception):
    pass


def _client(settings: Settings):
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, NoCredentialsError
    except ImportError as e:  # pragma: no cover
        raise BedrockUnavailable(f"boto3 not available: {e}") from e
    try:
        return boto3.client("bedrock-runtime", region_name=settings.bedrock.region)
    except (BotoCoreError, NoCredentialsError) as e:
        raise BedrockUnavailable(f"could not create Bedrock client: {e}") from e


# Opus 4.7+ removed the sampling parameters (temperature/top_p/top_k); sending
# temperature to them is a 400 on the Messages API and is rejected by Bedrock
# Converse. Sonnet 4.6 and Opus 4.6 still accept it, so we only omit it for the
# model families that dropped it. Match on the bare family tag so the `us.`
# cross-region inference-profile prefix doesn't matter.
_NO_SAMPLING_PARAMS = ("opus-4-7", "opus-4-8")


def _supports_sampling(model_id: str) -> bool:
    return not any(tag in model_id for tag in _NO_SAMPLING_PARAMS)


def _converse(settings: Settings, system: str, user: str, *, model_id: str | None = None) -> str:
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

    client = _client(settings)
    mid = model_id or settings.bedrock.model_id
    inference: dict = {"maxTokens": settings.bedrock.max_tokens}
    if _supports_sampling(mid):
        inference["temperature"] = 0
    try:
        resp = client.converse(
            modelId=mid,
            system=[{"text": system}],
            messages=[{"role": "user", "content": [{"text": user}]}],
            inferenceConfig=inference,
        )
    except (ClientError, BotoCoreError, NoCredentialsError) as e:
        raise BedrockUnavailable(f"Bedrock invocation failed: {e}") from e
    return resp["output"]["message"]["content"][0]["text"]


def _extract_json(text: str) -> dict:
    """Pull the first JSON object out of a model response (tolerates code fences/prose)."""
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    blob = fenced.group(1) if fenced else None
    if blob is None:
        start = text.find("{")
        end = text.rfind("}")
        blob = text[start : end + 1] if start != -1 and end > start else text
    return json.loads(blob)


def _to_ecosystem(value: str | None) -> Ecosystem:
    if not value:
        return Ecosystem.OTHER
    v = value.strip().lower()
    if v in GHSA_ECOSYSTEM_TO_ECOSYSTEM:
        return GHSA_ECOSYSTEM_TO_ECOSYSTEM[v]
    try:
        return Ecosystem(v)
    except ValueError:
        return Ecosystem.OTHER


def _packages_from_json(items: list[dict]) -> list[TargetPackage]:
    out: list[TargetPackage] = []
    for it in items or []:
        name = (it.get("name") or "").strip()
        if not name:
            continue
        out.append(
            TargetPackage(
                name=name,
                ecosystem=_to_ecosystem(it.get("ecosystem")),
                affected_range=(it.get("affected_range") or None),
                patched_version=(it.get("patched_version") or None),
            )
        )
    return out


_ADVISORY_SYSTEM = (
    "You extract structured supply-chain vulnerability data from advisory text. "
    "Return ONLY a JSON object, no prose. Schema: "
    '{"cve": string|null, "summary": string|null, "packages": '
    '[{"name": string, "ecosystem": one of '
    "[pypi,npm,go,cargo,rubygems,composer,nuget,maven,gha,other], "
    '"affected_range": string|null, "patched_version": string|null}]}. '
    "affected_range uses comparator syntax like '>=1.23,<2.7.0'. "
    "Only include packages the text explicitly says are affected/compromised."
)


def extract_advisory(text: str, *, source_url: str | None, settings: Settings) -> Advisory:
    user = f"Source URL: {source_url or 'n/a'}\n\nAdvisory text:\n{text[:_MAX_INPUT_CHARS]}"
    raw = _converse(settings, _ADVISORY_SYSTEM, user)
    data = _extract_json(raw)
    return Advisory(
        label=data.get("cve") or (source_url or "advisory"),
        packages=_packages_from_json(data.get("packages", [])),
        cve=data.get("cve"),
        summary=data.get("summary"),
        source_url=source_url,
    )


_COMPROMISED_SYSTEM = (
    "You extract compromised/malicious packages from supply-chain threat-intel text "
    "(e.g. a blog post about an npm/PyPI compromise). Return ONLY a JSON object: "
    '{"packages": [{"name": string, "ecosystem": one of '
    "[pypi,npm,go,cargo,rubygems,composer,nuget,maven,gha,other], "
    '"affected_range": string|null}]}. '
    "Use the specific compromised version(s) as affected_range (e.g. '==1.2.3' or "
    "'>=1.0.0,<1.0.5'). If no specific package is named, return an empty list."
)


def extract_compromised(text: str, *, settings: Settings) -> list[TargetPackage]:
    raw = _converse(settings, _COMPROMISED_SYSTEM, text[:_MAX_INPUT_CHARS])
    data = _extract_json(raw)
    return _packages_from_json(data.get("packages", []))


_REACHABILITY_SYSTEM = (
    "You analyze CVE/vulnerability advisories to determine if exploitation requires a "
    "specific code usage pattern. Return ONLY a JSON object: "
    '{"applicable": bool, "description": string|null, "patterns": list[string]}. '
    "Set applicable=true ONLY if the vulnerability is NOT triggered by simply having the "
    "package installed — the code must use a specific API, configuration, or argument "
    "combination. In that case, list the minimal set of code tokens that ALL must appear "
    "for the vulnerable usage to be present. Each token is searched literally in code. "
    "PREFER plain identifiers (class, function, method, or symbol names like "
    "'ProxyManager' or 'connection_from_url') — these are reliably searchable. You MAY "
    "also include literal argument strings (e.g. 'assert_same_host=False'), but always "
    "include at least one plain identifier so the pattern can be located. Only list "
    "tokens you can ground in the advisory text — do not guess API names. "
    "If the vulnerability affects all uses of the package regardless of how it is called, "
    "set applicable=false and return an empty patterns list."
)


def extract_reachability(advisory: Advisory, *, settings: Settings) -> ReachabilityPattern | None:
    """Use Bedrock to extract a code-reachability pattern from the advisory.

    Feeds the full advisory body (description) when available — the short summary alone
    rarely names the class/function/argument tokens we need. Returns None if the
    vulnerability affects all uses of the package (no specific pattern required), the
    advisory lacks the detail to identify a pattern, or Bedrock is unavailable.
    """
    adv = advisory
    detail = (adv.description or adv.summary or "")[:_MAX_INPUT_CHARS]
    facts = json.dumps(
        {
            "cve": adv.cve,
            "ghsa": adv.ghsa,
            "summary": adv.summary,
            "packages": [{"name": p.name, "ecosystem": p.ecosystem.value} for p in adv.packages],
            "advisory_detail": detail,
        },
        indent=2,
    )
    raw = _converse(
        settings, _REACHABILITY_SYSTEM, facts, model_id=settings.bedrock.reachability_model_id
    )
    data = _extract_json(raw)
    if not data.get("applicable"):
        return None
    patterns = [p for p in (data.get("patterns") or []) if isinstance(p, str) and p.strip()]
    if not patterns:
        return None
    return ReachabilityPattern(
        description=data.get("description") or "specific usage pattern required",
        patterns=patterns,
    )


_WRITEUP_SYSTEM = (
    "You are a security engineer writing a concise, factual impact summary for a "
    "supply-chain assessment. 2-4 sentences. State the verdict and what it means for "
    "remediation. Do not speculate beyond the data provided. Plain prose, no preamble."
)


def writeup(assessment: Assessment, *, settings: Settings) -> str:
    adv = assessment.advisory
    confirmed_reachable = [
        f.repo for f in assessment.findings
        if f.reachability and f.reachability.reachable is True
    ]
    not_reachable = [
        f.repo for f in assessment.findings
        if f.reachability and f.reachability.reachable is False
    ]
    facts = {
        "target": adv.label,
        "cve": adv.cve,
        "summary": adv.summary,
        "verdict": assessment.verdict.value,
        "repos_scanned": assessment.repos_scanned,
        "affected": [f"{f.repo} ({f.package} {f.version or '?'})" for f in assessment.affected],
        "possibly_affected": [
            f"{f.repo} ({f.package})" for f in assessment.possibly_affected
        ],
        "coverage_gaps": len(assessment.caveats),
        "reachability_pattern": (
            adv.reachability_pattern.description if adv.reachability_pattern else None
        ),
        "confirmed_reachable": confirmed_reachable,
        "not_code_reachable": not_reachable,
    }
    raw = _converse(
        settings,
        _WRITEUP_SYSTEM,
        json.dumps(facts, indent=2),
        model_id=settings.bedrock.writeup_model_id,
    )
    return raw.strip()
