# Self-Addressed Spoofs from Rented VPSes: Fake DocuSign and OAuth Phishing Campaign

- **Tooling:** Microsoft 365 / EOP, INKY, Microsoft Purview (compliance search), Exchange Online PowerShell
- **Detection type:** Email filter verdict (high-confidence phish) and gateway rules
- **Initial classification:** High-confidence phish, quarantined
- **Verdict:** True Positive (credential / OAuth phishing campaign)

## Alert Overview

Two quarantined emails at the same organization, a day apart. Each was sent "from" the recipient's own address to themselves:

- **Message 1:** a DocuSign signature request with a "security code" for an alternate signing method.
- **Message 2:** an "Employee Handbook & Policy Updates" notice with a button to view the handbook.

From = To looked like a user emailing themselves, and that was my first read of Message 1. It was wrong. During review, Message 1 was released by mistake and had to be pulled back.

## Environment (generalized)

- Microsoft 365 with Exchange Online Protection, no Defender for Office 365 license (no Threat Explorer, no Safe Links click data)
- Third-party email gateway behind EOP
- The organization's SPF record ends in softfail (`~all`)

## Investigation

1. **Where the mail really came from.** Reading the Received chain bottom-up, both messages entered Microsoft from VPSes at ColoCrossing, a hosting provider that rents cheap servers. `DIR:INB`, `X-MS-PublicTrafficType: Email` and the gateway's "Outside" tag all marked them inbound external. A real self-send never leaves the tenant.
2. **Authentication.** SPF softfail, no DKIM signature, DMARC fail, composite authentication fail. No ARC header, so no forwarding hop could explain the failures.
3. **Filter verdicts.** Microsoft: SCL 9, high-confidence phish. The gateway: phishing content, suspicious URL, spoofed internal sender.
4. **Message 1 content.** Real DocuSign mail is sent from DocuSign's own domain with DKIM, not from the customer's domain through a VPS. The "security code" base64-decoded to the recipient's email address. Real access codes are random; phishing kits use the encoded address to personalize the link and prefill the fake sign-in page.
5. **Message 2 link.** The button pointed at Microsoft's real OAuth authorize endpoint requesting Microsoft Graph scopes. VirusTotal rated it clean, which is expected: the domain is genuinely Microsoft. The attack runs through OAuth consent or redirect abuse, so the meaningful indicators are the app's `client_id` and the `redirect_uri`. The URL also showed kit fingerprints:
   - a `state` value that base64-decoded to the recipient's address
   - an unfilled kit placeholder for the recipient's encoded email
   - repeated slashes and URL encoding layered over and over to slip past scanners
6. **Same campaign.** Same organization, same self-addressed pattern, same hosting provider (different servers), same authentication failures, same base64-recipient behavior.
7. **Alternative considered.** The organization uses outside developers who might run a sending server nobody added to SPF. That would explain the softfail, but not per-user self-addressing, DocuSign impersonation, scanner evasion, or kit placeholders. I asked for confirmation through the client anyway.

## Verdict & Reasoning

**True positive.** Both messages are phishing from one campaign that spoofs the organization's own domain. The softfail SPF record is why they were quarantined instead of rejected, which put a human release decision in the path.

## Accepted Risk

- Without Defender there's no click log. Message 1's user confirmed by phone that she didn't open or click it, and her sign-in logs were the backstop.
- The developer question is still open with the client. Until it's answered, the blocking rule is scoped to unauthenticated mail only, so an authenticated legitimate sender isn't affected.

## Response / Disposition

- **Message 1 (released by mistake):** the quarantine page can't recall a released message, so I purged it with a Purview compliance search and soft-delete purge action. Along the way I worked through three errors: the module blocked by execution policy, a sign-in broker error (`0x80070520`) fixed by turning off WAM, and the search-only session requirement. The purge completed and the user confirmed no click.
- **Message 2:** release request denied; left in quarantine.
- **Blocking without changing SPF** (the client wanted to keep its SPF record), broadest first:
  - a mail flow rule rejecting outside mail that claims the organization's domain and fails DMARC
  - a spoof block for the hosting provider's infrastructure in the Tenant Allow/Block List
  - IP blocks in EOP and the gateway as cleanup, since attackers rotate servers
- Recommended DMARC enforcement with "honor DMARC policy" turned on, so these get rejected outright.
- Folded the release gate, the purge steps and the troubleshooting table into the [email analysis](../playbooks/email-analysis-runbook.md) and [email response](../playbooks/email-response-runbook.md) runbooks.

## Lessons Learned

- **Run the release gate before touching Release.** A high-confidence phish verdict is a stop, not a starting point.
- **Self-addressed mail is a spoof pattern, not a reassurance.** The attacker sets From, To and Return-Path.
- **A clean URL scan on a Microsoft sign-in link means nothing.** Look at the OAuth parameters, not the domain.
- **Base64 strings that decode to the recipient's address are a kit fingerprint.**
- **Pivot on infrastructure, not sender address.** The sender changes with every victim.
- **Know how to pull back a released message before you need to.** The release-to-purge window is what matters, and the tool errors cost time.
