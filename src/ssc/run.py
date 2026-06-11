"""Orchestration: tie classify/resolve -> detect -> report -> sinks together.

Entry points are called by the CLI (and thus by the GitHub Actions workflows).
"""

from __future__ import annotations

import os
import subprocess

from ssc import report
from ssc.config import Settings, env
from ssc.inventory import GitHubClient, detect
from ssc.models import Assessment
from ssc.resolve import resolve
from ssc.sinks import step_summary


def github_token() -> str:
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        return token
    try:
        out = subprocess.run(
            ["gh", "auth", "token"], capture_output=True, text=True, check=True
        )
        return out.stdout.strip()
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(
            "No GITHUB_TOKEN in environment and `gh auth token` failed. "
            "Set GITHUB_TOKEN (the GitHub App installation token in CI)."
        ) from e


def run_url() -> str | None:
    server = os.environ.get("GITHUB_SERVER_URL")
    repo = os.environ.get("GITHUB_REPOSITORY")
    run_id = os.environ.get("GITHUB_RUN_ID")
    if server and repo and run_id:
        return f"{server}/{repo}/actions/runs/{run_id}"
    return None


def emit(
    assessment: Assessment,
    settings: Settings,
    *,
    advisory_url: str | None,
    write_step_summary: bool = True,
) -> str | None:
    """Render and fan out to all configured sinks. Sink failures never abort the run.

    Returns the Notion page URL if one was created. `write_step_summary=False` lets a
    caller (e.g. discover) own the Step Summary and render a single combined document.
    """
    writeup = None
    try:
        from ssc import bedrock

        writeup = bedrock.writeup(assessment, settings=settings)
    except Exception as e:  # noqa: BLE001
        print(f"[warn] writeup skipped (Bedrock unavailable?): {e}")

    markdown = report.render_markdown(assessment, writeup)
    if write_step_summary:
        step_summary.write(markdown)

    notion_url: str | None = None
    if settings.notion.enabled and env("NOTION_TOKEN") and settings.notion.database_id:
        try:
            from ssc.sinks.notion import NotionSink

            sink = NotionSink(env("NOTION_TOKEN"), settings.notion.database_id)
            notion_url = sink.create_page(
                assessment, markdown, run_id=os.environ.get("GITHUB_RUN_ID")
            )
            print(f"[notion] {notion_url}")
        except Exception as e:  # noqa: BLE001
            print(f"[warn] Notion sink failed: {e}")

    if settings.slack.enabled and env("SLACK_BOT_TOKEN") and settings.slack.channel_id:
        try:
            from ssc.sinks.slack import SlackSink, assessment_blocks, group_mention

            tldr_text = report.tldr(assessment)
            # Ping on-call SecEng only when there's an actual hit to triage, so
            # "Not affected" sweeps — and sweeps where every affected repo is confirmed
            # code-unreachable — stay quiet. A finding with reachable/unknown/unassessed
            # reachability still counts (see Assessment.triage_candidates).
            if settings.slack.alert_group_id and assessment.triage_candidates:
                tldr_text = f"{group_mention(settings.slack.alert_group_id)} {tldr_text}"
            blocks = assessment_blocks(
                tldr_text,
                notion_url=notion_url,
                run_url=assessment.run_url,
                advisory_url=advisory_url,
            )
            SlackSink(env("SLACK_BOT_TOKEN"), settings.slack.channel_id).post(
                tldr_text, blocks=blocks
            )
        except Exception as e:  # noqa: BLE001
            print(f"[warn] Slack sink failed: {e}")

    return notion_url


def run_assess(*, target: str, input_type: str, settings_path: str) -> int:
    settings = Settings.load(settings_path)
    client = GitHubClient(github_token(), timeout=settings.github.request_timeout)

    advisory = resolve(target, input_type, client, settings)
    if not advisory.packages:
        msg = (
            f"Could not resolve any affected package for `{target}`. "
            "If this is a CVE not yet in the GitHub Advisory DB, retry later or pass a "
            "package+range or an advisory URL."
        )
        print(msg)
        step_summary.write(f"# Supply-chain impact: {target}\n\n{msg}\n")
        return 0

    print(
        f"Resolved {advisory.label}: {len(advisory.packages)} affected package(s)",
        flush=True,
    )
    assessment = detect(
        advisory, settings, client, triaged_via="dispatch", run_url=run_url()
    )

    from ssc import reachability

    reachability.assess(advisory, assessment, client, settings)

    emit(assessment, settings, advisory_url=advisory.source_url)
    print(
        f"verdict={assessment.verdict.value} "
        f"affected={len(assessment.affected)} "
        f"possibly={len(assessment.possibly_affected)} "
        f"scanned={assessment.repos_scanned}"
    )
    return 0


def run_discover(*, settings_path: str) -> int:
    from ssc import discover

    return discover.run(settings_path=settings_path)
