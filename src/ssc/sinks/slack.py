"""Post an assessment to Slack via chat.postMessage (bot token).

Supports threading (return the parent ts, reply with thread_ts) and Block Kit URL
buttons (Open Notion / View run / View advisory). Action/stateful buttons are out of
scope — they'd need a Slack interactivity endpoint this GHA-only tool doesn't run.
"""

from __future__ import annotations

import requests

_POST = "https://slack.com/api/chat.postMessage"


class SlackError(Exception):
    pass


class SlackSink:
    def __init__(self, token: str, channel_id: str) -> None:
        self.token = token
        self.channel_id = channel_id

    def post(
        self,
        text: str,
        *,
        blocks: list[dict] | None = None,
        thread_ts: str | None = None,
    ) -> str:
        payload: dict = {"channel": self.channel_id, "text": text}
        if blocks:
            payload["blocks"] = blocks
        if thread_ts:
            payload["thread_ts"] = thread_ts
        resp = requests.post(
            _POST,
            headers={"Authorization": f"Bearer {self.token}"},
            json=payload,
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        if not data.get("ok"):
            raise SlackError(data.get("error", "unknown Slack error"))
        return data.get("ts", "")


def group_mention(group_id: str) -> str:
    """Render a Slack user-group (subteam) mention that notifies its members.

    Plain channel posts don't ping anyone under default per-channel prefs; a
    subteam mention does. Must appear in the rendered blocks (not just `text`)
    to trigger the notification — see SlackSink.post / assessment_blocks.
    """
    return f"<!subteam^{group_id}>"


def link_buttons(
    *, notion_url: str | None, run_url: str | None, advisory_url: str | None
) -> list[dict]:
    elements = []
    if notion_url:
        elements.append(_button("Open Notion", notion_url))
    if run_url:
        elements.append(_button("View run", run_url))
    if advisory_url:
        elements.append(_button("View advisory", advisory_url))
    return [{"type": "actions", "elements": elements}] if elements else []


def _button(label: str, url: str) -> dict:
    return {"type": "button", "text": {"type": "plain_text", "text": label}, "url": url}


def assessment_blocks(tldr_text: str, **links: str | None) -> list[dict]:
    blocks: list[dict] = [
        {"type": "section", "text": {"type": "mrkdwn", "text": tldr_text}}
    ]
    blocks.extend(link_buttons(**links))
    return blocks
