# Email Response Runbook

What to do once the [Email Analysis Runbook](email-analysis-runbook.md) has given a verdict. Every step uses INKY, built-in M365 portals, or free web tools; PowerShell only where there is no portal option. **[MDO]** = optional shortcut that needs Defender for Office 365.

**Portals:** Defender `security.microsoft.com` · Exchange admin center (EAC) `admin.exchange.microsoft.com` · Entra `entra.microsoft.com` · M365 admin `admin.microsoft.com`

---

## 1. Malicious

1. **Deny the release** and tell the user in plain language why and what to watch for.
2. **Purge** any delivered copies found in the INKY search (analysis runbook step 1). See *Purge* below.
3. **Block:** INKY → add the sender address or domain to the block list.
   - Don't block your own client's domain when it was spoofed; fix SPF/DMARC instead (item 7).
4. **Check for clicks:**
   - Ask the user what they opened, clicked, or typed.
   - Entra → Users → All users → the user → **Sign-in logs** → last 24 hours (or since delivery). Look for Success sign-ins from unfamiliar locations, IPs, or apps.
   - Browser history on their device via RMM for the phishing domain.
   - [MDO] Explorer → message → URL clicks.
5. **If they clicked and entered credentials:**
   - Entra → user → **Revoke sessions**.
   - M365 admin → Active users → user → **Reset password**.
   - Entra → user → **Authentication methods** → delete any method the user didn't add.
   - EAC → Recipients → Mailboxes → user → check **Email forwarding** → remove anything unknown.
   - Inbox rules (no admin portal view): have the user check Outlook → Settings → Mail → **Rules**, or run `Get-InboxRule -Mailbox <upn>` in Exchange Online PowerShell. Remove rules that delete, move, or forward mail.
6. **If they ran an attachment:** isolate the endpoint in EDR and investigate.
7. **Your client's own domain was spoofed:** check SPF and DMARC at [MXToolbox SuperTool](https://mxtoolbox.com/SuperTool.aspx) → `SPF Record Lookup` and `DMARC Lookup`.
   - SPF ends in `~all` (softfail) → change to `-all` at the DNS host.
   - DMARC is `p=none` → move to `p=quarantine`, then `p=reject`.
   - Confirm every legitimate sender (M365, marketing tools, scanners) is in SPF first, or real mail will bounce.

## 2. Benign

1. INKY → quarantine → message → **Release** to the original recipient(s). Report it to INKY as a false positive.
2. Allow-list only if it will keep getting caught, as narrowly as possible (one address, with an expiry).
3. Tell the user it's safe.

## 3. Close out (both)

- [ ] **Write three summaries:**
  - **Client-facing** (to the user): plain language, no jargon. What it was, whether they need to do anything, and what to watch for. If a release was denied, say so kindly and what to do instead.
  - **Internal** (to your manager): a few sentences covering what happened, the verdict, the impact, and the actions taken. Include anything that went wrong (e.g. an accidental release) and how it was contained.
  - **Technical** (ticket notes): human-readable sections for what happened, how you knew (the evidence), what was done, root cause and recommendation, and status. Mark open items as `[Pending]`.
- [ ] **Ticket:** verdict, evidence (the four release-gate checks from the analysis runbook), actions, status. Defang IOCs: `hxxps://bad[.]com`, `203.0.113[.]10`.

---

## Purge

Fastest: have the user delete it, or open their mailbox in OWA (Full Access) and delete it. Then run the purge for the audit trail.

No portal option without MDO, so this is PowerShell. Requires the **Compliance Search** + **Search And Purge** roles. Run in a **non-admin** PowerShell window.

**Fill in these three lines first.** Everything after them runs as-is.

| Variable | Put in | Example |
|---|---|---|
| `$Admin` | Your admin sign-in email for that tenant | `admin@client.com` |
| `$Mailbox` | The affected user's email, or `All` for every mailbox | `jdoe@client.com` |
| `$Subject` | A unique piece of the subject line, such as a reference code (not a common word) | `REF-8K2Q7Z` |

```powershell
$Admin   = "admin@client.com"
$Mailbox = "jdoe@client.com"
$Subject = "REF-8K2Q7Z"
```

Then run, one line at a time:

```powershell
$Name = "Phish-Purge-$(Get-Date -Format yyyyMMdd-HHmm)"
Set-ExecutionPolicy RemoteSigned -Scope Process -Force
Connect-IPPSSession -UserPrincipalName $Admin -DisableWAM -EnableSearchOnlySession
New-ComplianceSearch -Name $Name -ExchangeLocation $Mailbox -ContentMatchQuery "subject:`"$Subject`""
Start-ComplianceSearch $Name
Get-ComplianceSearch $Name | fl Status,Items
New-ComplianceSearchAction -SearchName $Name -Purge -PurgeType SoftDelete -Confirm:$false
Get-ComplianceSearchAction "$($Name)_Purge" | fl Status,Results
```

- After `Get-ComplianceSearch`: wait for `Status: Completed`, and only run the purge line if `Items` matches the delivered copies INKY showed.
- Done when the last command shows `Completed` with the expected item count.
- [MDO] Explorer → select the messages → Take action → **Soft delete**.

| Error | Fix |
|---|---|
| Module could not be loaded | Run the `Set-ExecutionPolicy` line first |
| `0x80070520` logon session does not exist | Non-admin window + `-DisableWAM` |
| Reconnect with `-EnableSearchOnlySession` | `Disconnect-ExchangeOnline -Confirm:$false`, reconnect with the flag, rerun `Start-ComplianceSearch` |
| Cmdlet not recognized | Connection failed; fix that first |
| Partner/delegated access | Add `-DelegatedOrganization <clientdomain>` to the connect line |
