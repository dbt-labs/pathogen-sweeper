from ssc.models import Advisory, Assessment, Ecosystem, TargetPackage
from ssc.sinks.notion import (
    _CHUNK,
    _MAX_TABLE_ROWS,
    NotionSink,
    _parse_inline,
    markdown_to_blocks,
)


def _multi_pkg_assessment():
    adv = Advisory(
        label="GHSA-FW8C-XR5C-95F9",
        ghsa="GHSA-fw8c-xr5c-95f9",
        packages=[
            TargetPackage("axios", Ecosystem.NPM, "==1.14.1"),
            TargetPackage("axios", Ecosystem.NPM, "==0.30.4"),
        ],
    )
    return Assessment(advisory=adv, repos_scanned=979)


def test_parse_inline_bold():
    segs = _parse_inline("**GHSA:** foo")
    assert segs[0] == {"type": "text", "text": {"content": "GHSA:"}, "annotations": {"bold": True}}
    assert segs[1]["text"]["content"] == " foo"


def test_parse_inline_code():
    segs = _parse_inline("affected: `==1.14.1`")
    assert segs[0]["text"]["content"] == "affected: "
    assert segs[1] == {
        "type": "text",
        "text": {"content": "==1.14.1"},
        "annotations": {"code": True},
    }


def test_parse_inline_link():
    segs = _parse_inline("[GitHub Actions run](https://example.com/run)")
    assert len(segs) == 1
    assert segs[0]["text"] == {"content": "GitHub Actions run", "link": {"url": "https://example.com/run"}}


def test_parse_inline_plain():
    segs = _parse_inline("plain text")
    assert segs == [{"type": "text", "text": {"content": "plain text"}}]


def test_parse_inline_empty():
    segs = _parse_inline("")
    assert segs == [{"type": "text", "text": {"content": ""}}]


def test_parse_inline_italic():
    segs = _parse_inline("_Detection source: GitHub SBOM._")
    assert len(segs) == 1
    assert segs[0]["text"]["content"] == "Detection source: GitHub SBOM."
    assert segs[0]["annotations"] == {"italic": True}


def test_parse_inline_italic_mixed():
    segs = _parse_inline("_italic_ and **bold**")
    italic = [s for s in segs if s.get("annotations", {}).get("italic")]
    bold = [s for s in segs if s.get("annotations", {}).get("bold")]
    assert italic and italic[0]["text"]["content"] == "italic"
    assert bold and bold[0]["text"]["content"] == "bold"


def test_parse_inline_underscores_in_identifier_not_italic():
    text = "repo my_org_foo and python_dateutil here"
    segs = _parse_inline(text)
    assert segs == [{"type": "text", "text": {"content": text}}]


def test_parse_inline_bold_inside_italic():
    segs = _parse_inline("_see **Possibly affected** now_")
    assert all(s["annotations"]["italic"] for s in segs), "whole span should be italic"
    bold = [s for s in segs if s["annotations"].get("bold")]
    assert bold and bold[0]["text"]["content"] == "Possibly affected"


def test_markdown_to_blocks_renders_bold_in_bullet():
    md = "- **Package:** `axios` (npm)\n"
    blocks = markdown_to_blocks(md)
    assert len(blocks) == 1
    rt = blocks[0]["bulleted_list_item"]["rich_text"]
    bold_segs = [s for s in rt if s.get("annotations", {}).get("bold")]
    code_segs = [s for s in rt if s.get("annotations", {}).get("code")]
    assert bold_segs, "expected a bold segment for **Package:**"
    assert code_segs, "expected a code segment for `axios`"


def test_markdown_to_blocks_renders_table():
    md = "| Repo | Status |\n| --- | --- |\n| example-org/foo | Affected |\n"
    blocks = markdown_to_blocks(md)
    assert len(blocks) == 1
    tbl = blocks[0]
    assert tbl["type"] == "table"
    assert tbl["table"]["table_width"] == 2
    assert tbl["table"]["has_column_header"] is True
    # Rows nest inside the `table` object, not as a sibling block-level `children`,
    # or Notion rejects the page-create (table.children should be defined).
    assert "children" not in tbl
    rows = tbl["table"]["children"]
    assert len(rows) == 2
    assert rows[0]["table_row"]["cells"][0][0]["text"]["content"] == "Repo"
    assert rows[1]["table_row"]["cells"][0][0]["text"]["content"] == "example-org/foo"


def test_markdown_to_blocks_truncates_large_table():
    rows = "\n".join(f"| example-org/repo{i} | Affected |" for i in range(60))
    md = f"| Repo | Status |\n| --- | --- |\n{rows}\n"
    blocks = markdown_to_blocks(md)
    assert blocks[0]["type"] == "table"
    children = blocks[0]["table"]["children"]
    # header + (cap - 1) data rows + 1 truncation note
    assert len(children) == _MAX_TABLE_ROWS + 1
    last = children[-1]["table_row"]["cells"][0][0]["text"]["content"]
    assert "truncated" in last


def test_markdown_to_blocks_renders_link_in_paragraph():
    md = "[GitHub Actions run](https://example.com/run)\n"
    blocks = markdown_to_blocks(md)
    assert len(blocks) == 1
    rt = blocks[0]["paragraph"]["rich_text"]
    link_segs = [s for s in rt if s["text"].get("link")]
    assert link_segs, "expected a link segment"
    assert link_segs[0]["text"]["link"]["url"] == "https://example.com/run"


def test_markdown_to_blocks_chunks_long_text():
    # Notion rejects any rich_text segment over 2000 chars; a long summary must split.
    md = "x" * 2501
    blocks = markdown_to_blocks(md)
    rt = blocks[0]["paragraph"]["rich_text"]
    assert len(rt) == 2
    assert all(len(s["text"]["content"]) <= _CHUNK for s in rt)
    assert "".join(s["text"]["content"] for s in rt) == md


def test_properties_deduplicates_package_names():
    sink = NotionSink("tok", "db")
    props = sink._properties(_multi_pkg_assessment(), run_id=None)
    pkg_text = props["Package"]["rich_text"][0]["text"]["content"]
    assert pkg_text == "axios", f"expected 'axios', got {pkg_text!r}"


def test_properties_includes_all_affected_ranges():
    sink = NotionSink("tok", "db")
    props = sink._properties(_multi_pkg_assessment(), run_id=None)
    rng_text = props["Affected range"]["rich_text"][0]["text"]["content"]
    assert "==1.14.1" in rng_text
    assert "==0.30.4" in rng_text
