# Threat Triages

Real-world endpoint security alert triages from my work in IT operations. Each case walks through how I investigated an EDR detection, what evidence I weighed, how I reached a verdict, and what I took away from it.

## Confidentiality & Sanitization

Everything here is written to be **safe to share publicly**. Protecting the organizations and people I support comes first.

Before anything is published, it is stripped of:

- Organization, client, site, and tenant names
- Hostnames, usernames, and any personal information
- IP addresses, domains, and network details
- Console URLs, alert IDs, storyline IDs, and other tenant-specific identifiers
- File hashes or artifacts that originate from a client environment
- Screenshots and raw exports (these never leave the work environment)

What remains is the **methodology**: the type of alert, the behaviors observed, the reasoning, and the outcome. Dates are limited to month and year. No case contains information that could identify where it happened.

## What These Cases Demonstrate

- Alert triage in **SentinelOne** (Behavioral AI, Reputation, storyline / process tree analysis, Deep Visibility)
- Email header analysis in **Microsoft 365** (SPF, DKIM, DMARC, ARC, composite authentication) behind a third-party gateway, including callback phishing (TOAD) from compromised legitimate tenants
- Mapping and challenging **MITRE ATT&CK** detections against observed evidence
- Telling apart true positives, false positives, and noisy-but-benign software, including PUP vs. infostealer calls
- Remediating per-user malware across every profile with reusable **Datto RMM** PowerShell components
- EDR health troubleshooting: rebuilding timelines across System, MsiInstaller, and SentinelOne logs, and remediating remotely through RMM
- Risk-based decision making and documenting accepted risk
- Clear incident write-ups for both technical and non-technical readers

## Cases

| Date | Case | Tooling | Verdict |
|---|---|---|---|
| Nov 2026 | [System optimizer flagged as ransomware by Behavioral AI](cases/2026-11-system-optimizer-behavioral-ai-false-positive.md) | SentinelOne EDR | False Positive |
| Nov 2026 | [Legitimate vendor email quarantined: DMARC fail explained by ARC](cases/2026-11-email-gateway-arc-dmarc-quarantine-false-positive.md) | INKY, Microsoft 365, Exchange Online PowerShell | False Positive |
| Nov 2026 | [SentinelOne agent left disabled by an interrupted upgrade](cases/2026-11-sentinelone-agent-disabled-interrupted-upgrade.md) | SentinelOne EDR, Datto RMM, Windows Event Logs | Benign (no tampering) |
| Nov 2026 | [Fake "Geek Squad" renewal invoice: callback phishing from a compromised tenant](cases/2026-11-geek-squad-callback-phishing-true-positive.md) | INKY, Microsoft 365 / EOP, Exchange Online PowerShell | True Positive |
| Nov 2026 | [Fake PDF utility caught by reputation before it ran](cases/2026-11-fake-pdf-utility-reputation-true-positive.md) | SentinelOne EDR, OneDrive | True Positive |
| Nov 2026 | [OneBrowser updater: browser hijacker removed across all profiles](cases/2026-11-onebrowser-updater-pup-true-positive.md) | SentinelOne EDR, VirusTotal, Datto RMM | True Positive (PUP) |
| Nov 2026 | [AceLauncher (TamperedChef / EvilAI): fake manual finder turned infostealer](cases/2026-11-acelauncher-tamperedchef-infostealer-true-positive.md) | SentinelOne EDR, Datto RMM | True Positive (Infostealer) |
| Nov 2026 | ["DLL hijacking" alert on the RMM agent caused by a leftover update file](cases/2026-11-rmm-agent-stale-update-file-dll-hijack-false-positive.md) | SentinelOne EDR, Datto RMM | False Positive |
| Nov 2026 | ["3 Day Blinds" offer: one newly registered domain, six rotating lures](cases/2026-11-blinds-brand-impersonation-nrd-spam-true-positive.md) | INKY, Microsoft 365 / EOP, RDAP | True Positive |

## Structure

```
cases/        One write-up per triage
_template.md  The format every case follows
```
