"""Write an assessment as a page in the Notion "Vuln Assessments" database.

Uses the stable 2022-06-28 REST API with parent `database_id`. Property names must
match the DB schema (see the schema-update task): Title, CVE, Package, Ecosystem,
Affected range, Patched version, Verdict, Hit repos, Possibly affected repos,
Triaged at, Triaged via, Run id.
"""

from __future__ import annotations

import datetime as dt
import json
import re

import requests

from ssc import report
from ssc.models import Assessment

_API = "https://api.notion.com/v1"
_VERSION = "2022-06-28"
_MAX_BLOCKS = 95
_MAX_TABLE_ROWS = 50
_CHUNK = 1900

# Italic requires non-alphanumeric flanking so underscores inside identifiers
# (python_dateutil, org/my_repo) are not mistaken for emphasis.
_INLINE_MD = re.compile(
    r"\*\*(.+?)\*\*|`([^`]+)`|\[([^\]]+)\]\(([^)]+)\)|(?<![A-Za-z0-9_])_([^_\n]+)_(?![A-Za-z0-9_])"
)


def _rich_text(s: str) -> list[dict]:
    s = s or ""
    chunks = [
        {"type": "text", "text": {"content": s[i : i + _CHUNK]}}
        for i in range(0, len(s), _CHUNK)
    ]
    return chunks or [{"type": "text", "text": {"content": ""}}]


def _annotate(segments: list[dict], key: str) -> list[dict]:
    for seg in segments:
        seg.setdefault("annotations", {})[key] = True
    return segments


def _parse_inline(text: str) -> list[dict]:
    """Parse inline markdown into Notion rich_text segments.

    Bold and italic recurse so nested emphasis (e.g. **bold** inside an _italic_ span)
    keeps both annotations. Code spans and links are leaves.
    """
    segments: list[dict] = []
    pos = 0
    for m in _INLINE_MD.finditer(text):
        if m.start() > pos:
            segments.append({"type": "text", "text": {"content": text[pos : m.start()]}})
        if m.group(1) is not None:  # **bold**
            segments.extend(_annotate(_parse_inline(m.group(1)), "bold"))
        elif m.group(2) is not None:  # `code`
            segments.append(
                {"type": "text", "text": {"content": m.group(2)}, "annotations": {"code": True}}
            )
        elif m.group(3) is not None:  # [text](url)
            segments.append(
                {"type": "text", "text": {"content": m.group(3), "link": {"url": m.group(4)}}}
            )
        else:  # _italic_
            segments.extend(_annotate(_parse_inline(m.group(5)), "italic"))
        pos = m.end()
    if pos < len(text):
        segments.append({"type": "text", "text": {"content": text[pos:]}})
    return segments or [{"type": "text", "text": {"content": ""}}]


def _inline(text: str) -> list[dict]:
    """Parse inline markdown, then split any segment over Notion's 2000-char
    rich_text cap into ≤_CHUNK pieces (a long advisory summary 400s otherwise),
    carrying annotations and link onto each piece."""
    out: list[dict] = []
    for seg in _parse_inline(text):
        content = seg["text"]["content"]
        if len(content) <= _CHUNK:
            out.append(seg)
            continue
        for i in range(0, len(content), _CHUNK):
            piece = {"type": "text", "text": {**seg["text"], "content": content[i : i + _CHUNK]}}
            if "annotations" in seg:
                piece["annotations"] = seg["annotations"]
            out.append(piece)
    return out


def _heading(level: int, text: str) -> dict:
    key = f"heading_{min(level, 3)}"
    return {"object": "block", "type": key, key: {"rich_text": _inline(text)}}


def _paragraph(text: str) -> dict:
    return {"object": "block", "type": "paragraph", "paragraph": {"rich_text": _inline(text)}}


def _bullet(text: str) -> dict:
    return {
        "object": "block",
        "type": "bulleted_list_item",
        "bulleted_list_item": {"rich_text": _inline(text)},
    }


def _code(text: str) -> dict:
    return {
        "object": "block",
        "type": "code",
        "code": {"rich_text": _rich_text(text), "language": "markdown"},
    }


def _table_row(cells: list[str], width: int) -> dict:
    padded = (cells + [""] * width)[:width]
    return {
        "object": "block",
        "type": "table_row",
        "table_row": {"cells": [_inline(c) for c in padded]},
    }


def _table(table_lines: list[str]) -> dict:
    """Convert markdown pipe-table lines into a Notion table block with table_row children.

    Assumes machine-generated input from report.py: the only separator row is the
    `| --- | --- |` line, and no cell contains a literal `|`.
    """
    # Drop the markdown header separator (only dashes/colons/pipes/spaces, with a dash).
    data_rows = [
        line for line in table_lines if not (re.fullmatch(r"[\s|:-]+", line) and "-" in line)
    ]
    if not data_rows:
        return _code("\n".join(table_lines))
    parsed = [[c.strip() for c in line.strip().strip("|").split("|")] for line in data_rows]
    # Notion caps children per block (~100); bound a huge impacted-repos table so it
    # degrades to a truncation note instead of 400-ing the whole page create.
    truncated = len(parsed) > _MAX_TABLE_ROWS
    if truncated:
        parsed = parsed[:_MAX_TABLE_ROWS]
    width = max(len(r) for r in parsed)
    table_rows = [_table_row(r, width) for r in parsed]
    if truncated:
        table_rows.append(
            _table_row(["… truncated — see the GitHub Actions run for the full table."], width)
        )
    # The table_row children must nest INSIDE the `table` object when a table is
    # created inline via POST /v1/pages — a sibling block-level `children` is
    # rejected ("table.children should be defined"), unlike most parent blocks.
    return {
        "object": "block",
        "type": "table",
        "table": {
            "table_width": width,
            "has_column_header": True,
            "has_row_header": False,
            "children": table_rows,
        },
    }


def markdown_to_blocks(md: str) -> list[dict]:
    """Pragmatic markdown -> Notion blocks. Table runs become Notion table blocks."""
    blocks: list[dict] = []
    table_buf: list[str] = []

    def flush_table() -> None:
        if table_buf:
            blocks.append(_table(table_buf[:]))
            table_buf.clear()

    for line in md.splitlines():
        if line.startswith("|"):
            table_buf.append(line)
            continue
        flush_table()
        if not line.strip():
            continue
        if line.startswith("### "):
            blocks.append(_heading(3, line[4:]))
        elif line.startswith("## "):
            blocks.append(_heading(2, line[3:]))
        elif line.startswith("# "):
            blocks.append(_heading(1, line[2:]))
        elif line.startswith("- "):
            blocks.append(_bullet(line[2:]))
        else:
            blocks.append(_paragraph(line))
    flush_table()
    if len(blocks) > _MAX_BLOCKS:
        blocks = blocks[:_MAX_BLOCKS]
        blocks.append(_paragraph("… truncated — see the GitHub Actions run for the full report."))
    return blocks


class NotionSink:
    def __init__(self, token: str, database_id: str) -> None:
        self.database_id = database_id
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {token}",
                "Notion-Version": _VERSION,
                "Content-Type": "application/json",
            }
        )

    def _properties(self, assessment: Assessment, run_id: str | None) -> dict:
        adv = assessment.advisory
        c = report.counts(assessment)
        first = adv.packages[0] if adv.packages else None
        eco = first.ecosystem.value if first else "other"
        names = ", ".join(dict.fromkeys(p.name for p in adv.packages)) or adv.label
        ranges = list(dict.fromkeys(p.affected_range for p in adv.packages if p.affected_range))
        rng = ", ".join(ranges) if ranges else "various"
        patched = first.patched_version if first and first.patched_version else ""
        today = dt.date.today().isoformat()
        props: dict = {
            "Title": {"title": _rich_text(f"{adv.label} — {assessment.verdict.value}")},
            "CVE": {"rich_text": _rich_text(adv.cve or "")},
            "Package": {"rich_text": _rich_text(names)},
            "Ecosystem": {"select": {"name": eco}},
            "Affected range": {"rich_text": _rich_text(rng)},
            "Patched version": {"rich_text": _rich_text(patched)},
            "Verdict": {"select": {"name": assessment.verdict.value}},
            "Hit repos": {"number": c["hit_repos"]},
            "Possibly affected repos": {"number": c["possibly_affected_repos"]},
            "Triaged at": {"date": {"start": today}},
            "Triaged via": {"select": {"name": assessment.triaged_via}},
            "Run id": {"rich_text": _rich_text(run_id or "")},
        }
        # Only record a reachability count when reachability was actually assessed — an
        # empty cell means "not assessed", distinct from an assessed-but-zero result.
        if adv.reachability_pattern is not None:
            props["Reachable repos"] = {"number": c["reachable_repos"]}
        return props

    def create_page(
        self, assessment: Assessment, markdown: str, *, run_id: str | None = None
    ) -> str:
        payload = {
            "parent": {"database_id": self.database_id},
            "properties": self._properties(assessment, run_id),
            "children": markdown_to_blocks(markdown),
        }
        resp = self.session.post(f"{_API}/pages", json=payload, timeout=30)
        resp.raise_for_status()
        return resp.json().get("url", "")


def _state_session(token: str) -> requests.Session:
    s = requests.Session()
    s.headers.update(
        {
            "Authorization": f"Bearer {token}",
            "Notion-Version": _VERSION,
            "Content-Type": "application/json",
        }
    )
    return s


def get_state(token: str, page_id: str) -> dict:
    """Read the discover-mode watermark JSON from a page's `State` rich-text property."""
    resp = _state_session(token).get(f"{_API}/pages/{page_id}", timeout=30)
    resp.raise_for_status()
    rich = (resp.json().get("properties", {}).get("State") or {}).get("rich_text", [])
    text = "".join(seg.get("plain_text", "") for seg in rich).strip()
    return json.loads(text) if text else {}


def set_state(token: str, page_id: str, state: dict) -> None:
    """Write the discover-mode watermark JSON back to the `State` property."""
    body = {
        "properties": {
            "State": {
                "rich_text": [
                    {"type": "text", "text": {"content": json.dumps(state, separators=(",", ":"))}}
                ]
            }
        }
    }
    resp = _state_session(token).patch(f"{_API}/pages/{page_id}", json=body, timeout=30)
    resp.raise_for_status()
