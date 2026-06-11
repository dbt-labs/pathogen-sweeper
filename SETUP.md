# Setup & configuration

`pathogen-sweeper` runs entirely inside **GitHub Actions** — there is no always-on
infrastructure to provision. Setup is a matter of (1) giving it read access to the
org you want to scan, and (2) optionally wiring up Bedrock (for AI features) and the
Notion / Slack sinks.

- **Required:** a GitHub App for org-wide read access.
- **Optional (AI features):** AWS Bedrock via GitHub OIDC. Without it, CVE and
  package inputs still work end to end — only advisory-URL parsing, threat-feed
  extraction, reachability, and prose generation need it.
- **Optional (output):** Notion and/or Slack sinks. Both are disabled by default.

> All secrets below are stored as **GitHub Actions repository secrets**
> (`Settings → Secrets and variables → Actions`). Non-secret configuration lives in
> `config/settings.yml`.

---

## 1. GitHub App (required)

The org fan-out reads each repo's dependency-graph SBOM, and reachability uses code
search — both via a short-lived **GitHub App installation token** (not a PAT).

1. Create a GitHub App in your org: **Org Settings → Developer settings → GitHub Apps
   → New GitHub App**.
2. Permissions (read-only):
   - **Repository → Contents: Read-only**
   - **Repository → Metadata: Read-only**
3. Install the App into your org with **"All repositories"** (so newly created repos
   are covered automatically).
4. Generate a **private key** for the App (downloads a `.pem`).
5. Store as repo secrets:
   - `APP_ID` — the App's numeric ID.
   - `APP_PRIVATE_KEY` — the full contents of the `.pem` file.

The workflows mint an installation token at runtime for the repo's owner org
(`owner: ${{ github.repository_owner }}`).

Set the org to scan in `config/settings.yml`:

```yaml
github:
  org: your-github-org
```

---

## 2. AWS Bedrock via GitHub OIDC (optional — enables AI features)

AI features run on Claude via Amazon Bedrock. Access is brokered by **GitHub OIDC**,
so there are **no long-lived AWS keys** — the workflow assumes a scoped IAM role using
a short-lived OIDC token.

1. In the AWS account, add GitHub as an OIDC identity provider (if not already present):
   - Provider URL: `https://token.actions.githubusercontent.com`
   - Audience: `sts.amazonaws.com`
2. Create an IAM role with a **trust policy** scoped to this repo:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Principal": {
           "Federated": "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com"
         },
         "Action": "sts:AssumeRoleWithWebIdentity",
         "Condition": {
           "StringEquals": {
             "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"
           },
           "StringLike": {
             "token.actions.githubusercontent.com:sub": "repo:<OWNER>/<REPO>:*"
           }
         }
       }
     ]
   }
   ```

3. Attach a **permissions policy** allowing Bedrock invocation:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Action": [
           "bedrock:InvokeModel",
           "bedrock:InvokeModelWithResponseStream"
         ],
         "Resource": "*"
       }
     ]
   }
   ```

4. In the **Bedrock console → Model access**, enable the Claude models you intend to
   use in the chosen region.
5. Store as repo secrets:
   - `AWS_ROLE_ARN` — the role's ARN.
   - `AWS_REGION` — e.g. `us-east-1`.
6. Pick models in `config/settings.yml` (the `us.` prefix selects the on-demand
   cross-region inference profile required for Claude 4.x):

   ```yaml
   bedrock:
     region: us-east-1
     model_id: us.anthropic.claude-sonnet-4-6
     reachability_model_id: us.anthropic.claude-opus-4-8   # highest-judgment step
     writeup_model_id: us.anthropic.claude-sonnet-4-6
   ```

> **The OIDC trust is scoped to the repo name.** If you rename or move the repo, update
> the trust policy's `sub` condition to match, or `AssumeRoleWithWebIdentity` will be
> rejected and AI features will silently degrade (the run still exits 0). Confirm
> Bedrock actually fired by checking the run log for a `[reachability] Pattern: …` line
> and the prose paragraph in the report.

---

## 3. Notion sink (optional)

Writes an assessment page per run, and (for discover mode) stores per-source
watermarks. Disabled by default.

1. Create a Notion **internal integration**
   (https://www.notion.so/my-integrations) and copy its token.
2. Store the token as the `NOTION_TOKEN` repo secret.
3. Create an **assessments database** with these properties (names must match exactly):

   | Property | Type |
   | --- | --- |
   | `Title` | Title |
   | `CVE` | Text |
   | `Package` | Text |
   | `Ecosystem` | Select |
   | `Affected range` | Text |
   | `Patched version` | Text |
   | `Verdict` | Select |
   | `Hit repos` | Number |
   | `Possibly affected repos` | Number |
   | `Reachable repos` | Number |
   | `Triaged at` | Date |
   | `Triaged via` | Select |
   | `Run id` | Text |

4. (Discover mode) Create a **state page** that has a `State` text property — this
   holds the per-source watermark JSON.
5. **Share** both the database and the state page with your integration
   (`••• → Connections → <your integration>`).
6. Enable and point at them in `config/settings.yml`:

   ```yaml
   notion:
     database_id: "<assessments database id>"
     state_page_id: "<state page id>"
     enabled: true
   ```

   (The id is the 32-character hex in the Notion URL.)

---

## 4. Slack sink (optional)

Posts a TLDR per assessment, optionally @-mentioning an on-call group on a real hit.
Disabled by default.

1. Create a Slack app (https://api.slack.com/apps) and add the **`chat:write`** bot
   scope.
2. Install the app to your workspace and copy the **Bot User OAuth Token**
   (`xoxb-…`).
3. Store it as the `SLACK_BOT_TOKEN` repo secret.
4. **Invite the bot** to the destination channel (`/invite @your-bot`).
5. Enable and configure in `config/settings.yml`:

   ```yaml
   slack:
     channel_id: "<channel id>"        # e.g. C0123456789
     alert_group_id: "<subteam id>"    # optional; e.g. S0123456789 — @-mention on a hit
     enabled: true
   ```

   A plain channel post does not notify anyone; the optional user-group (subteam)
   mention is what actually pings on-call. Leave `alert_group_id` empty to disable it.

---

## Secrets summary

| Secret | Required? | Purpose |
| --- | --- | --- |
| `APP_ID` | ✅ | GitHub App id (org-wide read) |
| `APP_PRIVATE_KEY` | ✅ | GitHub App private key |
| `AWS_ROLE_ARN` | optional | IAM role assumed via OIDC for Bedrock |
| `AWS_REGION` | optional | AWS region for Bedrock |
| `NOTION_TOKEN` | optional | Notion integration token |
| `SLACK_BOT_TOKEN` | optional | Slack bot token |

The AWS step is skipped automatically when `AWS_ROLE_ARN` is unset, and the Notion /
Slack sinks are skipped when their token + config are absent. Missing optional
credentials warn and continue — they never hard-fail a run.

---

## Running it

**assess** (on demand) — from the CLI or the Actions UI:

```bash
gh workflow run assess.yml -f target="CVE-2025-..."               # a CVE (deterministic)
gh workflow run assess.yml -f target="package-name >=2.1.0,<2.2.4"       # package + range
gh workflow run assess.yml -f target="package1,package2,package3"        # comma-separated list
gh workflow run assess.yml -f target="https://<advisory-or-blog>"   # freeform URL (Claude parses)
```

Or: **Actions → assess → Run workflow**, then paste the target.

**discover** (scheduled) — runs on the cron in `.github/workflows/discover.yml`
(weekday mornings UTC by default; adjust to taste) and can also be dispatched manually
from the Actions tab. It only alerts on disclosures newer than the watermark stored in
Notion, so the Notion sink must be configured for discover to persist state.

**Locally** (for development):

```bash
uv sync
uv run ssc assess --target "CVE-2025-..."
uv run ssc discover
```

Local runs need a `GITHUB_TOKEN` in the environment (or `gh auth token`), plus AWS /
Notion / Slack credentials if you want those features.
