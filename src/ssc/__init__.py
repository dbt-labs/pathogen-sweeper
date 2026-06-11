"""pathogen-sweeper: supply-chain impact assessor for a GitHub org.

Detection-only: given a CVE / package+range / advisory URL, determine which non-archived
org repos are Affected / Possibly affected / Not affected, from GitHub's dependency graph.
Bedrock (Claude) is used only for advisory parsing and report prose — never for detection.
"""

__version__ = "0.1.0"
