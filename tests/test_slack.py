from ssc.sinks.slack import assessment_blocks, group_mention


def test_group_mention_renders_subteam_syntax():
    # Bare "@handle" doesn't ping; "<!subteam^ID>" does.
    assert group_mention("S0EXAMPLEID") == "<!subteam^S0EXAMPLEID>"


def test_mention_lands_in_rendered_section_not_just_fallback():
    # The mention must be inside the block section text (what Slack renders) to
    # actually notify the group — not only in the message-level fallback text.
    text = f"{group_mention('S0EXAMPLEID')} :mag: hit"
    blocks = assessment_blocks(text, notion_url=None, run_url=None, advisory_url=None)
    assert blocks[0]["text"]["text"] == text
