"""Tests for Bedrock extraction parsing (no live model calls — _converse is patched)."""

import json
from unittest.mock import patch

from ssc import bedrock
from ssc.config import (
    BedrockConfig,
    DiscoverConfig,
    GitHubConfig,
    NotionConfig,
    Settings,
    SlackConfig,
)
from ssc.models import Advisory, Ecosystem, TargetPackage


def _settings():
    return Settings(
        GitHubConfig(org="example-org"),
        BedrockConfig(),
        NotionConfig(),
        SlackConfig(),
        DiscoverConfig(),
    )


def _advisory(**kw) -> Advisory:
    return Advisory(
        label="CVE-2026-44431",
        cve="CVE-2026-44431",
        packages=[TargetPackage("urllib3", Ecosystem.PYPI, ">=1.23,<2.7.0")],
        **kw,
    )


def test_extract_reachability_applicable_returns_pattern():
    payload = json.dumps(
        {
            "applicable": True,
            "description": "ProxyManager + connection_from_url + assert_same_host=False",
            "patterns": ["ProxyManager", "connection_from_url", "assert_same_host=False"],
        }
    )
    adv = _advisory(summary="urllib3 redirect leak")
    with patch("ssc.bedrock._converse", return_value=payload):
        rp = bedrock.extract_reachability(adv, settings=_settings())

    assert rp is not None
    assert rp.patterns == ["ProxyManager", "connection_from_url", "assert_same_host=False"]
    assert "ProxyManager" in rp.description


def test_extract_reachability_not_applicable_returns_none():
    payload = json.dumps({"applicable": False, "description": None, "patterns": []})
    with patch("ssc.bedrock._converse", return_value=payload):
        rp = bedrock.extract_reachability(_advisory(), settings=_settings())
    assert rp is None


def test_extract_reachability_applicable_but_empty_patterns_returns_none():
    payload = json.dumps({"applicable": True, "description": "x", "patterns": []})
    with patch("ssc.bedrock._converse", return_value=payload):
        rp = bedrock.extract_reachability(_advisory(), settings=_settings())
    assert rp is None


def test_extract_reachability_prefers_full_description_over_summary():
    payload = json.dumps({"applicable": True, "description": "x", "patterns": ["Foo"]})
    adv = _advisory(summary="short", description="the full advisory body with API details")
    with patch("ssc.bedrock._converse", return_value=payload) as conv:
        bedrock.extract_reachability(adv, settings=_settings())

    user_prompt = conv.call_args[0][2]  # _converse(settings, system, user)
    assert "the full advisory body with API details" in user_prompt


def test_extract_reachability_uses_reachability_model_id():
    payload = json.dumps({"applicable": False, "description": None, "patterns": []})
    settings = _settings()
    with patch("ssc.bedrock._converse", return_value=payload) as conv:
        bedrock.extract_reachability(_advisory(), settings=settings)

    assert conv.call_args.kwargs["model_id"] == settings.bedrock.reachability_model_id
    assert "opus" in settings.bedrock.reachability_model_id


def test_supports_sampling_drops_temperature_for_opus_47_plus():
    assert bedrock._supports_sampling("anthropic.claude-sonnet-4-6") is True
    assert bedrock._supports_sampling("us.anthropic.claude-opus-4-6") is True
    assert bedrock._supports_sampling("us.anthropic.claude-opus-4-7") is False
    assert bedrock._supports_sampling("us.anthropic.claude-opus-4-8") is False


def _fake_bedrock_client(captured: dict):
    class _Client:
        def converse(self, **kwargs):
            captured.update(kwargs)
            return {"output": {"message": {"content": [{"text": "{}"}]}}}

    return _Client()


def test_converse_sends_temperature_for_sonnet():
    captured: dict = {}
    settings = _settings()
    with patch("ssc.bedrock._client", return_value=_fake_bedrock_client(captured)):
        bedrock._converse(settings, "sys", "usr", model_id="us.anthropic.claude-sonnet-4-6")
    assert captured["inferenceConfig"]["temperature"] == 0


def test_converse_omits_temperature_for_opus_48():
    captured: dict = {}
    settings = _settings()
    with patch("ssc.bedrock._client", return_value=_fake_bedrock_client(captured)):
        bedrock._converse(settings, "sys", "usr", model_id="us.anthropic.claude-opus-4-8")
    assert "temperature" not in captured["inferenceConfig"]
    assert captured["modelId"] == "us.anthropic.claude-opus-4-8"
