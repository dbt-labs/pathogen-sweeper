# Contributing to pathogen-sweeper

Thanks for your interest in improving pathogen-sweeper! Contributions of all
kinds — bug reports, fixes, new threat-intel sources, docs — are welcome.

> **Maintenance expectations:** this project is maintained on a **best-effort**
> basis and is provided as-is, without any SLA (see the README). We review issues
> and pull requests as time allows.

## Reporting bugs & requesting features

Open a GitHub issue. For anything security-sensitive, **do not**
open a public issue — follow [SECURITY.md](SECURITY.md) instead.

A good bug report includes: what you ran (the target / mode), what you expected,
what happened, and the relevant lines from the GitHub Actions run log.

## Development setup

pathogen-sweeper uses [uv](https://docs.astral.sh/uv/) and targets Python 3.12+.

```bash
uv sync                 # create the venv and install deps (incl. dev group)
uv run ruff check .     # lint
uv run pytest           # run the test suite
```

The unit tests are fully offline — no GitHub, AWS, Notion, or Slack credentials are
needed. Network calls are mocked with `responses`, and Bedrock calls are patched.

## Making a change

1. Fork the repo and create a topic branch.
2. Keep changes focused; match the existing code style (the CI runs `ruff` with the
   config in `pyproject.toml`).
3. Add or update tests for any behavior change. Detection logic is deterministic and
   well covered — please keep it that way.
4. Make sure `ruff check .` and `pytest` both pass locally.
5. Open a pull request describing the change and the motivation.

## Review process

All changes are reviewed via the owners listed in
[`.github/CODEOWNERS`](.github/CODEOWNERS). CI (lint + tests) must pass before a PR
can be merged. A maintainer must approve any GitHub Actions runs on your PR.

## Design principles to preserve

- **The impact determination is deterministic.** The LLM is used only for advisory
  parsing, threat-feed extraction, reachability-pattern extraction, and report prose
  — never to decide whether a repo is affected. Please keep that boundary intact.
- **Degrade gracefully.** Missing optional credentials (Bedrock / Notion / Slack)
  should warn and continue, never hard-fail a run.
- **Be honest as a security signal.** Reachability is deliberately biased away from
  false "not reachable" verdicts; preserve that bias.
