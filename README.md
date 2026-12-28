<div align="center">

# 🛡️ Threat Triages

**Real endpoint, email and sign-in alerts from my IT operations work: how I investigated each one, reached a verdict, and turned the lessons into runbooks**

![Status](https://img.shields.io/badge/Status-Active-2ea44f?style=for-the-badge)
![EDR](https://img.shields.io/badge/EDR-SentinelOne-6B0AEA?style=for-the-badge)
![Email and identity](https://img.shields.io/badge/Email_%26_Identity-Microsoft_365-0078D4?style=for-the-badge)
![Focus](https://img.shields.io/badge/Focus-Alert_Triage-C0392B?style=for-the-badge)

</div>

---

> ### 📖 Start here: [**"DLL hijacking" alert on the RMM agent →**](cases/rmm-agent-stale-update-file-dll-hijack-false-positive.md)
> A Critical "Ransomware" alert on software that runs as SYSTEM. The process tree, agent logs and file signature showed it was a leftover update file.

## 🎯 What it does

- **Shows the reasoning, not just the answer.** All 14 cases follow [one format](_template.md): what fired, the evidence, the verdict, the risk I accepted, the response and the lessons.
- **Tests the vendor's label.** SentinelOne labeled five of the seven endpoint alerts "Ransomware". None of them were.
- **Covers both outcomes.** Eight true positives, five false positives and one benign agent failure.
- **Turns incidents into runbooks.** Three runbooks give other techs the steps, red flags and traps.

### Skills shown

| Skill | See it in |
|---|---|
| **EDR triage:** process trees, detection engines, challenging MITRE ATT&CK mappings | [System optimizer](cases/system-optimizer-behavioral-ai-false-positive.md), [blocklisted app](cases/zoominfo-contact-contributor-blocklist-pua-true-positive.md) |
| **Malware response:** infostealer vs. PUP, removal across every user profile | [AceLauncher](cases/acelauncher-tamperedchef-infostealer-true-positive.md), [OneBrowser](cases/onebrowser-updater-pup-true-positive.md) |
| **Email header analysis:** SPF, DKIM, DMARC, ARC, composite authentication | [ARC and DMARC](cases/email-gateway-arc-dmarc-quarantine-false-positive.md), [rewritten link](cases/partner-forward-sophos-rewritten-link-false-positive.md) |
| **Phishing analysis:** callback scams, domain spoofing, OAuth phishing, purging a released message | [Geek Squad invoice](cases/geek-squad-callback-phishing-true-positive.md), [self-addressed spoofs](cases/self-addressed-spoof-phishing-campaign-true-positive.md) |
| **Identity investigation:** session IDs, Conditional Access, lockout codes, MFA changes | [iCloud Private Relay](cases/icloud-private-relay-location-lockout-false-positive.md), [credential attack](cases/m365-credential-attack-smart-lockout-blocked-true-positive.md) |
| **Log timelines:** System, MsiInstaller and SentinelOne logs read together | [Disabled EDR agent](cases/sentinelone-agent-disabled-interrupted-upgrade.md) |

## 🔎 Cases

### Endpoint

| Case | Tooling | Verdict |
|---|---|---|
| [AceLauncher (TamperedChef / EvilAI): fake manual finder turned infostealer](cases/acelauncher-tamperedchef-infostealer-true-positive.md) | SentinelOne EDR, Datto RMM | True Positive (infostealer) |
| ["DLL hijacking" alert on the RMM agent caused by a leftover update file](cases/rmm-agent-stale-update-file-dll-hijack-false-positive.md) | SentinelOne EDR, Datto RMM | False Positive |
| [SentinelOne agent left disabled by an interrupted upgrade](cases/sentinelone-agent-disabled-interrupted-upgrade.md) | SentinelOne EDR, Datto RMM, Windows Event Logs | Benign (no tampering) |
| ["Critical Ransomware" alert that was a blocklisted data-harvesting app](cases/zoominfo-contact-contributor-blocklist-pua-true-positive.md) | SentinelOne EDR, Datto RMM | True Positive (PUA) |
| [OneBrowser updater: browser hijacker removed across all profiles](cases/onebrowser-updater-pup-true-positive.md) | SentinelOne EDR, VirusTotal, Datto RMM | True Positive (PUP) |
| [Fake PDF utility caught by reputation before it ran](cases/fake-pdf-utility-reputation-true-positive.md) | SentinelOne EDR, OneDrive | True Positive (never ran) |
| [System optimizer flagged as ransomware by Behavioral AI](cases/system-optimizer-behavioral-ai-false-positive.md) | SentinelOne EDR | False Positive |

### Email

| Case | Tooling | Verdict |
|---|---|---|
| [Self-addressed spoofs from rented VPSes: fake DocuSign and OAuth phishing campaign](cases/self-addressed-spoof-phishing-campaign-true-positive.md) | Microsoft 365 / EOP, INKY, Microsoft Purview, Exchange Online PowerShell | True Positive |
| [Fake "Geek Squad" renewal invoice: callback phishing from a compromised tenant](cases/geek-squad-callback-phishing-true-positive.md) | INKY, Microsoft 365 / EOP, Exchange Online PowerShell | True Positive |
| ["3 Day Blinds" offer: one newly registered domain, six rotating lures](cases/blinds-brand-impersonation-nrd-spam-true-positive.md) | INKY, Microsoft 365 / EOP, RDAP | True Positive |
| [Legitimate vendor email quarantined: DMARC fail explained by ARC](cases/email-gateway-arc-dmarc-quarantine-false-positive.md) | INKY, Microsoft 365, Exchange Online PowerShell | False Positive |
| ["Misleading link" on a partner forward caused by the partner's own link rewriter](cases/partner-forward-sophos-rewritten-link-false-positive.md) | INKY, Microsoft 365 | False Positive |

### Identity

| Case | Tooling | Verdict |
|---|---|---|
| [Credential attack after a suspicious "Quarantine" sign-in page, stopped by Smart Lockout](cases/m365-credential-attack-smart-lockout-blocked-true-positive.md) | Microsoft Entra ID, Microsoft 365 | True Positive (attempt blocked) |
| [Account locked for an out-of-state sign-in that was the user's own iPhone on iCloud Private Relay](cases/icloud-private-relay-location-lockout-false-positive.md) | Microsoft Entra ID, Conditional Access, Microsoft 365 / EOP, INKY | False Positive |

## 📋 Runbooks

When an investigation exposes a missed step, a tool error or an easy wrong call, the fix goes into a runbook. Each one says where to click, what to enter and which results are red flags.

| Runbook | Purpose |
|---|---|
| [Email Analysis](playbooks/email-analysis-runbook.md) | Release gate, then step-by-step analysis to reach a verdict on a suspicious email |
| [Email Response](playbooks/email-response-runbook.md) | Actions after the verdict: block, purge, compromise checks, SPF/DMARC hardening and close-out |
| [SentinelOne Suspicious File](playbooks/sentinelone-suspicious-file-runbook.md) | Source, file-structure and execution checks for suspicious documents, with a Datto RMM component and a sandboxed PDF check |

The email runbooks need no Defender for Office 365 license. PowerShell is used there only where no portal option exists.

## 🔒 Security notes

These cases come from real work, so protecting the organizations and people involved comes first. Before publishing, I remove:

- Organization, client, site, tenant, user and host names
- IP addresses, domains and network details from an environment
- Console URLs, and alert, storyline and tenant IDs
- File hashes from a client environment
- Screenshots and raw exports, which never leave the work environment

Public details stay where they help the analysis, such as malware names, impersonated brands and provider network numbers. Runbook examples use placeholder values. Run the response commands and scripts only on systems you are authorized to manage.

## 🧰 Tech stack

| Tool | Purpose |
|---|---|
| SentinelOne | Endpoint detections, process trees, event search and quarantine |
| Datto RMM and PowerShell | Remote evidence collection, cleanup and verification |
| INKY | Email gateway verdicts, message search and block lists |
| Microsoft 365: EOP, Exchange Online, Purview | Quarantine, message trace, header evidence and purging mail |
| Microsoft Entra ID | Sign-in logs, audit logs and Conditional Access results |
| VirusTotal and RDAP / WHOIS | File reputation and domain age |
| Message Header Analyzer, CyberChef and urlscan.io | Header parsing, decoding and link checks in the email runbooks |

## 📁 Repository map

| Path | Contents |
|---|---|
| [`cases/`](cases/) | One write-up per triage |
| [`playbooks/`](playbooks/) | Runbooks |
| [`_template.md`](_template.md) | The format every case follows |

## 🔗 Related work

| Repo | Focus |
|---|---|
| [SOC-Homelab](https://github.com/caleb57912/SOC-Homelab) | Detect and respond: a SOC segment defending a real home network |
| [AWS-Migration-Design](https://github.com/caleb57912/AWS-Migration-Design) | Cloud security architecture: a HIPAA-aligned migration in Terraform |
| [AI-Tools](https://github.com/caleb57912/AI-Tools) | Free, offline Windows tools for password hygiene and medical scans |
| [Coding-Projects](https://github.com/caleb57912/Coding-Projects) | Python security tooling, built from real tasks |

---
<div align="center">

**Caleb Santora** · Security+ · CySA+ · SecurityX · Associate of ISC2

[GitHub Profile](https://github.com/caleb57912)

</div>
