# Threat Triages

Sanitized write-ups of real EDR, email and sign-in alerts, plus the runbooks built from them. Markdown only: nothing to build, run or test.

## Layout
| Path | What it is |
|---|---|
| `cases/` | One file per triage, named `<short-description>-<verdict>.md` |
| `playbooks/` | Runbooks: email analysis, email response, SentinelOne suspicious file |
| `_template.md` | Section order for every case |

## Sanitization (check before every commit)
This repo is public and its cases come from real work. Never include:
- Organization, client, site, tenant, user or host names
- IP addresses, domains or network details from an environment
- Console URLs, or alert, storyline and tenant IDs
- File hashes or artifacts from a client environment
- Screenshots or raw exports

If a detail could identify where something happened, generalize it or leave it out. Use placeholders in examples.

## Conventions
- Start a case from `_template.md`: tooling, detection type, initial classification and verdict first, then the evidence.
- The verdict must follow from the evidence shown. Don't accept the vendor's label as proof, and record anything not verified under Accepted Risk.
- Add each new case or runbook to the matching table in `README.md`.
- Runbooks are numbered steps that say where to click, what to enter and which result is a red flag. Traps are listed separately, and analysis and response stay in separate runbooks.
- PowerShell is used only where no portal option exists, with the values to fill in at the top.
- Commit subjects look like `Add <topic> case`.
