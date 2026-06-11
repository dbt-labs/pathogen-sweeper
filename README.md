```text
 +                ###########                +
             #######   |   #######
          ####         |         ####
       ####            |            ####
      ###              |              ###
     ##                |                ##
    ##                 |                 ##
   ###             \ ' | ' /             ###
   ##             ' \(###)/ '             ##
  ###---------------(#####)---------------###
   ##             . /(###)\ .             ##
   ###             / ' | ' \             ###
    ##                 |                 ##
     ##                |                ##
      ###              |              ###
       ####            |            ####
          ####         |         ####
             #######   |   #######
 +                ###########                +

            _   _
 _ __  __ _| |_| |_  ___  __ _ ___ _ _ ___ ____ __ _____ ___ _ __  ___ _ _
| '_ \/ _` |  _| ' \/ _ \/ _` / -_) ' \___(_-< V  V / -_) -_) '_ \/ -_) '_|
| .__/\__,_|\__|_||_\___/\__, \___|_||_|  /__/\_/\_/\___\___| .__/\___|_|
|_|                      |___/                              |_|
```

# pathogen-sweeper

![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)
![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)

**End-to-end supply-chain attack response for a GitHub org.** Given a CVE, a package and version range, a comma-separated package list, a blog post, or an advisory URL, `pathogen-sweeper`
answers three questions across every non-archived repo in your org: **do we use it,
where, and how urgently?**

It runs entirely inside **GitHub Actions** — no always-on infrastructure, every run
ephemeral.

> **TL;DR** — point it at a disclosure; it tells you which repos pull in the affected
> package (straight from GitHub's resolved dependency graph), whether the vulnerable
> code path is actually reachable, and fans the verdict out to a GitHub Step Summary,
> Notion, and Slack. The impact determination is **deterministic Python** — the LLM
> never decides whether you're affected.

## The problem

When a supply-chain disclosure lands — malicious npm or PyPI packages, a critical CVE actively being exploited in the wild, a compromised GitHub Action — the first questions
are always the same: *do we pull this in? in which repos? at a vulnerable version? is
the vulnerable code path actually reachable?* Answering by hand (grep across repos,
eyeball lockfiles, check usage) is slow, inconsistent, and doesn't keep pace with how
often these attacks now happen. `pathogen-sweeper` automates that **detect → assess →
report** loop, and can proactively sweep threat-intel sources so you hear about
relevant disclosures before they become a fire drill.

## What it does, end to end

```mermaid
flowchart LR
    A["Target<br>CVE · package · list · URL"] --> B["Resolve<br>→ advisory"]
    B --> C["Detect<br>SBOM fan-out"]
    C --> D["Reachability<br>Claude + code search"]
    D --> E["Report + notify<br>Step Summary · Notion · Slack"]
```

1. **Resolve** the target into a structured advisory (package + affected range). CVE /
   GHSA / advisory-DB URLs resolve deterministically through GitHub's Advisory API; a
   freeform advisory or blog URL is fetched and parsed by Claude into structured
   packages.
2. **Detect** *(deterministic — no LLM)*. Fan out across every non-archived repo in the
   org, read each repo's GitHub dependency-graph SBOM, and bucket each hit. Repos whose
   graph can't be read are surfaced as coverage caveats, never silently dropped.
3. **Assess reachability.** For vulnerabilities only exploitable through a specific
   usage pattern, Claude extracts the minimal set of code tokens and GitHub Code Search
   checks whether they co-occur in each impacted repo — separating repos *using* the
   vulnerable pattern from those that merely carry the dependency. Skipped automatically
   when a vulnerability affects all uses.
4. **Report + notify.** One markdown report fans out to the GitHub Step Summary
   (always), a Notion page, and a Slack TLDR. Sink failures never abort a run.

## Detection

For each repo it answers: is the affected package installed, or *might* it be (declared
but unpinned / no lockfile)? Three buckets per repo:

- **Affected** — package present, resolved version is in the affected range.
- **Possibly affected** — package declared but version unresolved (unpinned / no
  lockfile).
- **Not affected** — absent, or resolved version outside the range.

Detection is the only source of truth for impact, and it is **pure deterministic
Python over GitHub's dependency graph**.

## Reachability assessment

Some vulnerabilities are only exploitable when the package is used a specific way (a
particular class + method + argument combination). After detection, Claude extracts the
required code tokens from the advisory, and for each affected / possibly-affected repo,
GitHub Code Search checks whether all of those tokens co-occur — surfacing repos that
are actually using the vulnerable pattern versus those that merely carry the dependency.

This is a **file-level heuristic, not call-path analysis**, and it is deliberately
biased toward honesty as a security signal:

- Only tokens the code-search index can reliably match (plain identifiers) can drive a
  *"not reachable"* verdict. Punctuated tokens (e.g. `assert_same_host=False`) aren't
  reliably indexed, so their apparent absence is treated as inconclusive — never as a
  confident "no".
- When searchable tokens co-occur but some required tokens can't be verified, the
  result is *unknown* rather than *reachable*.

When an advisory has no specific pattern, or Bedrock is unavailable, this stage is
skipped and the output is identical to detection-only. A missing reachability signal
never silences an alert.

## Reporting & notification

Every run renders a single markdown report — vulnerability details, verdict, a per-repo
impact table (with a **Reachable** column when reachability ran), and coverage caveats
— and fans it out to:

- **GitHub Step Summary** — always, on the Actions run page.
- **Notion** *(optional)* — an assessment page in your assessments database;
  reachability populates a "Reachable repos" count.
- **Slack** *(optional)* — a TLDR with verdict, repo counts, and a reachability
  breakdown; on-call can be @-mentioned only on a real, un-cleared hit.

## Two modes

- **assess** (`workflow_dispatch`) — run on demand against a single target the moment a
  disclosure lands.

  ```bash
  gh workflow run assess.yml -f target="CVE-2025-..."
  gh workflow run assess.yml -f target="package >=2.1.0,<2.2.4"
  gh workflow run assess.yml -f target="package1,package2,package3"
  gh workflow run assess.yml -f target="https://socket.dev/blog/..."
  ```

- **discover** (`schedule`) — sweep a customizable list of supply-chain-threat sources
  (`config/sources.yml`) — CISA KEV, the GitHub malware-advisory database, and RSS/Atom
  feeds — extract newly-disclosed compromised packages, run the same detect +
  reachability backbone across the org, and alert only on *new* hits. Per-source
  watermarks are stored in Notion, so each run only processes disclosures it hasn't seen.

## Where AI is used

Claude (on Amazon Bedrock) is used at exactly **four bounded call sites**: (1) parse a
freeform advisory URL/text into a structured advisory; (2) extract compromised packages
from threat-intel feeds (discover); (3) extract the reachability pattern — the code
tokens — from an advisory; and (4) write the human-readable impact summary.

> **The impact determination — which repos are affected, and at what version — is pure
> deterministic Python over GitHub's dependency graph. The LLM never decides whether
> you're affected.** Without Bedrock, CVE and package inputs still work end to end
> (zero LLM); only URL parsing, feed extraction, reachability, and prose require it.

## How it runs / access model

- **GitHub Actions only — no always-on infrastructure.** Every run is ephemeral.
- **GitHub App**, installed org-wide, **read-only** (`Contents: read` +
  `Metadata: read`). The minted installation token drives both SBOM reads and
  reachability code search.
- **AWS Bedrock via GitHub OIDC** — a scoped IAM role with `bedrock:InvokeModel`,
  trust limited to this repo. **No long-lived AWS keys.**
- **Notion / Slack** via bot tokens stored as repo secrets; both are optional and
  best-effort.

## Limitations & caveats

- **Reachability is a file-level heuristic, not call-path analysis** — all searchable
  tokens must co-occur in a single file. It's deliberately honest-biased: only
  plain-identifier tokens can drive a *"not reachable"* verdict; punctuated tokens the
  index can't match are reported *unknown*, never *no*.
- **Detection is only as good as the dependency graph** — repos with the graph
  disabled, no manifests, or unpinned / no-lockfile deps show up as *Possibly affected*
  or as coverage caveats. Surfaced, never hidden.
- **A green assess run does not by itself prove Bedrock fired.** Reachability and
  writeup degrade gracefully (warn + exit 0), so confirm AI actually ran by checking the
  run logs for the `[reachability] Pattern: …` line and the prose paragraph in the
  report.

## Quickstart

1. Create a read-only **GitHub App**, install it org-wide, and store `APP_ID` +
   `APP_PRIVATE_KEY` as repo secrets.
2. Set your org in `config/settings.yml` (`github.org`).
3. *(Optional)* Wire up Bedrock (OIDC role), Notion, and/or Slack.
4. Run **Actions → assess → Run workflow**, or `gh workflow run assess.yml -f
   target="CVE-2025-..."`.

**Full, step-by-step instructions — GitHub App, the OIDC trust policy, the Notion
database schema, and the Slack app — are in [SETUP.md](SETUP.md).**

## Local development

```bash
uv sync
uv run ruff check .
uv run pytest
```

The test suite is fully offline: GitHub/Notion/Slack calls are mocked and Bedrock is
patched, so no credentials are needed.

## Configuration

- `config/settings.yml` — org, Bedrock model + region, optional Notion/Slack targets,
  concurrency. Non-secret only; secrets live in GitHub Actions secrets.
- `config/sources.yml` — the discover-mode threat-intel source list (CISA KEV, GitHub
  malware advisories, RSS/Atom feeds, and optional Google Alerts).

## Support

This project is provided **as-is, without warranties or SLAs**, and is maintained on a
**best-effort** basis. Request changes or report bugs via
Github issues; there is no guaranteed response time. For security reports,
follow [SECURITY.md](SECURITY.md) — please don't open public issues for those.

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and our
[Code of Conduct](CODE_OF_CONDUCT.md).

## License

Licensed under the Apache License, Version 2.0 — see [LICENSE](LICENSE).
