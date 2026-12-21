# Threat Triages

Real-world security alert triages from my work in IT operations, and the SOPs and runbooks I built from them. Each case walks through how I investigated a detection, what evidence I weighed, how I reached a verdict, and what I took away from it.

## Confidentiality & Sanitization

Everything here is written to be **safe to share publicly**. Protecting the organizations and people I support comes first.

Before anything is published, it is stripped of:

- Organization, client, site, and tenant names
- Hostnames, usernames, and any personal information
- IP addresses, domains, and network details
- Console URLs, alert IDs, storyline IDs, and other tenant-specific identifiers
- File hashes or artifacts that originate from a client environment
- Screenshots and raw exports (these never leave the work environment)

What remains is the **methodology**: the type of alert, the behaviors observed, the reasoning, and the outcome. No case contains information that could identify where it happened.

## What These Cases Demonstrate

- Alert triage in **SentinelOne** (Behavioral AI, Reputation, storyline / process tree analysis, Deep Visibility)
- Email header analysis in **Microsoft 365** (SPF, DKIM, DMARC, ARC, composite authentication) behind a third-party gateway, including callback phishing (TOAD) from compromised legitimate tenants, self-addressed domain spoofing, OAuth consent phishing, and decoding sender-side link rewrites
- Sign-in investigation in **Microsoft Entra ID**: session ID and token analysis, Conditional Access results, and recognizing iCloud Private Relay egress behind location alerts, plus reading Smart Lockout error codes and diffing MFA method changes to rule out account takeover
- Mapping and challenging **MITRE ATT&CK** detections against observed evidence
- Telling apart true positives, false positives, and noisy-but-benign software, including PUP vs. infostealer calls, and reading the detection engine before trusting a classification label
- Remediating per-user malware across every profile with reusable **Datto RMM** PowerShell components
- EDR health troubleshooting: rebuilding timelines across System, MsiInstaller, and SentinelOne logs, and remediating remotely through RMM
- Incident recovery: purging a mistakenly released phish with Purview compliance search on a tenant without Defender
- Risk-based decision making and documenting accepted risk
- Turning real incidents into **SOPs and runbooks** other techs can follow without help
- Clear incident write-ups for both technical and non-technical readers

## Cases

| Case | Tooling | Verdict |
|---|---|---|
| [System optimizer flagged as ransomware by Behavioral AI](cases/system-optimizer-behavioral-ai-false-positive.md) | SentinelOne EDR | False Positive |
| [Legitimate vendor email quarantined: DMARC fail explained by ARC](cases/email-gateway-arc-dmarc-quarantine-false-positive.md) | INKY, Microsoft 365, Exchange Online PowerShell | False Positive |
| [SentinelOne agent left disabled by an interrupted upgrade](cases/sentinelone-agent-disabled-interrupted-upgrade.md) | SentinelOne EDR, Datto RMM, Windows Event Logs | Benign (no tampering) |
| [Fake "Geek Squad" renewal invoice: callback phishing from a compromised tenant](cases/geek-squad-callback-phishing-true-positive.md) | INKY, Microsoft 365 / EOP, Exchange Online PowerShell | True Positive |
| [Fake PDF utility caught by reputation before it ran](cases/fake-pdf-utility-reputation-true-positive.md) | SentinelOne EDR, OneDrive | True Positive |
| [OneBrowser updater: browser hijacker removed across all profiles](cases/onebrowser-updater-pup-true-positive.md) | SentinelOne EDR, VirusTotal, Datto RMM | True Positive (PUP) |
| [AceLauncher (TamperedChef / EvilAI): fake manual finder turned infostealer](cases/acelauncher-tamperedchef-infostealer-true-positive.md) | SentinelOne EDR, Datto RMM | True Positive (Infostealer) |
| ["DLL hijacking" alert on the RMM agent caused by a leftover update file](cases/rmm-agent-stale-update-file-dll-hijack-false-positive.md) | SentinelOne EDR, Datto RMM | False Positive |
| ["3 Day Blinds" offer: one newly registered domain, six rotating lures](cases/blinds-brand-impersonation-nrd-spam-true-positive.md) | INKY, Microsoft 365 / EOP, RDAP | True Positive |
| ["Critical Ransomware" alert that was a blocklisted data-harvesting app](cases/zoominfo-contact-contributor-blocklist-pua-true-positive.md) | SentinelOne EDR, Datto RMM | True Positive (PUA) |
| [Self-addressed spoofs from rented VPSes: fake DocuSign and OAuth phishing campaign](cases/self-addressed-spoof-phishing-campaign-true-positive.md) | Microsoft 365 / EOP, INKY, Microsoft Purview | True Positive |
| ["Misleading link" on a partner forward caused by the partner's own link rewriter](cases/partner-forward-sophos-rewritten-link-false-positive.md) | INKY, Microsoft 365 | False Positive |
| [Account locked for an out-of-state sign-in that was the user's own iPhone on iCloud Private Relay](cases/icloud-private-relay-location-lockout-false-positive.md) | Microsoft Entra ID, Conditional Access, Microsoft 365 / EOP, INKY | False Positive |
| [Credential attack after a fake "Quarantine" sign-in page, stopped by Smart Lockout](cases/m365-credential-attack-smart-lockout-blocked-true-positive.md) | Microsoft Entra ID (sign-in and audit logs), Microsoft 365 | True Positive (attempt blocked) |

## SOPs & Runbooks

Standard operating procedures written from cases in this repo. When an investigation exposes a gap (a step that was missed, a tool error, a judgment call a newer tech would get wrong), the fix goes into a runbook so the next person doesn't repeat it.

How they're built:

- **Written from real incidents.** Each step reflects something that actually happened during a triage, including the mistakes and how they were recovered from.
- **Actionable.** Every step says where to click, what to enter, and what result is a red flag. Explanations stay short; traps are listed separately.
- **No AI or premium licensing required.** Every step can be done by hand with the email gateway, built-in Microsoft 365 portals, or free web tools. PowerShell is used only where no portal option exists, with the values a tech must fill in called out at the top.
- **Split by phase.** Analysis (reaching a verdict) and response (acting on it) are separate runbooks, so a tech can hand off at the verdict.
- **Troubleshooting included.** Known tool errors hit during real incidents are listed with their fixes.
- **Sanitized.** Same rules as the cases: no client names, users, domains, or identifiers. Examples use placeholder values.
- **Reviewed and revised.** Runbooks are walked through by a working tech and updated when a step is unclear, too deep, or doesn't match the tools in use.

| Runbook | Purpose |
|---|---|
| [Email Analysis Runbook](playbooks/email-analysis-runbook.md) | Release gate and step-by-step analysis to reach a verdict on a suspicious email, using INKY, M365 portals, and free web tools |
| [Email Response Runbook](playbooks/email-response-runbook.md) | Actions after the verdict: block, purge, compromise checks, SPF/DMARC hardening, and close-out |
| [SentinelOne Suspicious File Runbook](playbooks/sentinelone-suspicious-file-runbook.md) | Source, file-structure and execution checks for suspicious-document alerts, with a Datto RMM download-source component and a sandboxed PDF check |

## Structure

```
cases/        One write-up per triage
playbooks/    SOPs and runbooks built from the cases
_template.md  The format every case follows
```
