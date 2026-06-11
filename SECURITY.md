# Security Policy

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
discussions, or pull requests.**

If you believe you have found a security vulnerability in `pathogen-sweeper`, report
it privately through the following channel:

- **Email** — `security@dbtlabs.com`.

Please include enough detail for us to reproduce and assess the issue:

- the type of issue and the affected component/file,
- step-by-step instructions to reproduce,
- proof-of-concept or exploit code, if available,
- the impact, including how an attacker might exploit it.

## What to expect

We will acknowledge your report, keep you informed of our progress, and let you
know when the issue is resolved. We ask that you give us a reasonable opportunity
to remediate before any public disclosure, and that your testing does not violate
the privacy of others, destroy data, or degrade any service.

## Scope

`pathogen-sweeper` runs entirely within GitHub Actions and uses only **read-only**
access to the repositories it scans. It holds no long-lived cloud credentials
(AWS access is brokered via short-lived GitHub OIDC tokens). Reports concerning
credential handling, token scoping, workflow injection, or the optional Notion /
Slack sinks are especially welcome.
