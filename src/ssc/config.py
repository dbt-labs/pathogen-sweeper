"""Load non-secret configuration from settings.yml.

Secrets are read from the environment (GitHub Actions secrets), never from this file.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import yaml


@dataclass
class GitHubConfig:
    org: str
    include_archived: bool = False
    max_workers: int = 6
    request_timeout: int = 30


@dataclass
class BedrockConfig:
    region: str = "us-east-1"
    model_id: str = "anthropic.claude-sonnet-4-6"
    # Reachability is the highest-judgment LLM step; default it to Opus.
    reachability_model_id: str = "anthropic.claude-opus-4-8"
    writeup_model_id: str = "anthropic.claude-sonnet-4-6"
    max_tokens: int = 4096


@dataclass
class NotionConfig:
    database_id: str = ""
    # Page id of the single row that holds discover-mode per-source watermarks.
    state_page_id: str = ""
    enabled: bool = True


@dataclass
class SlackConfig:
    channel_id: str = ""
    # Slack user-group (subteam) id to @-mention on a hit, e.g. on-call SecEng.
    # Empty disables the mention. Members get a real notification; bare channel
    # posts don't ping anyone under default per-channel notification prefs.
    alert_group_id: str = ""
    enabled: bool = True


@dataclass
class DiscoverConfig:
    sources_path: str = "config/sources.yml"


@dataclass
class Settings:
    github: GitHubConfig
    bedrock: BedrockConfig
    notion: NotionConfig
    slack: SlackConfig
    discover: DiscoverConfig

    @classmethod
    def load(cls, path: str = "config/settings.yml") -> Settings:
        with open(path, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        gh = raw.get("github", {})
        bedrock = raw.get("bedrock", {})
        notion = raw.get("notion", {})
        slack = raw.get("slack", {})
        discover = raw.get("discover", {})
        return cls(
            github=GitHubConfig(
                org=gh.get("org", ""),
                include_archived=bool(gh.get("include_archived", False)),
                max_workers=int(gh.get("max_workers", 6)),
                request_timeout=int(gh.get("request_timeout", 30)),
            ),
            bedrock=BedrockConfig(
                region=bedrock.get("region", "us-east-1"),
                model_id=bedrock.get("model_id", "anthropic.claude-sonnet-4-6"),
                reachability_model_id=bedrock.get("reachability_model_id")
                or "anthropic.claude-opus-4-8",
                writeup_model_id=bedrock.get("writeup_model_id")
                or bedrock.get("model_id", "anthropic.claude-sonnet-4-6"),
                max_tokens=int(bedrock.get("max_tokens", 4096)),
            ),
            notion=NotionConfig(
                database_id=notion.get("database_id", ""),
                state_page_id=notion.get("state_page_id", ""),
                enabled=bool(notion.get("enabled", True)),
            ),
            slack=SlackConfig(
                channel_id=slack.get("channel_id", ""),
                alert_group_id=slack.get("alert_group_id", ""),
                enabled=bool(slack.get("enabled", True)),
            ),
            discover=DiscoverConfig(
                sources_path=discover.get("sources_path", "config/sources.yml"),
            ),
        )


def env(name: str, default: str | None = None) -> str | None:
    """Read a secret/config value from the environment."""
    return os.environ.get(name, default)
