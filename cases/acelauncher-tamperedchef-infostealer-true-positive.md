# AceLauncher (TamperedChef / EvilAI): Fake Manual Finder Turned Infostealer

- **Tooling:** SentinelOne EDR (Behavioral AI, Event Search), Datto RMM (PowerShell components)
- **Detection type:** Behavioral AI, dynamic
- **Initial classification:** High severity, Suspicious confidence (Detect policy, not mitigated)
- **Verdict:** True Positive: infostealer malware, not just a PUP

## Alert Overview

SentinelOne Behavioral AI flagged `Manuals_AceLauncher (1).exe`, about 4 MB, on a client laptop. The user downloaded it in Edge and ran it from the Downloads folder. The "(1)" suffix means it was downloaded at least twice.

The site's policy was set to **Detect**, so nothing was mitigated automatically. The alert also sat unassigned **for days** before triage.

## Environment (generalized)

- Windows laptop, workgroup (non-domain)
- Managed through Datto RMM, with a privilege management tool on the device

## Investigation

**1. Signer and attribution**

The signer matched a public analysis (ASTRA Labs) that ties AceLauncher to the **TamperedChef / EvilAI** malvertising operation. That operation pushes fake manual-finder and PDF utilities through search ads; the apps work at first and later turn on infostealer behavior. The certificate has been **revoked**, which explains why SentinelOne listed a publisher but marked the file Not Signed.

**2. Behaviors in the alert**

| Behavior | Why it matters |
|---|---|
| Scheduled-task and Run-key persistence | Survives reboot |
| COM and file-association registration | Hooks into normal file opening |
| Process injection and hollowing | Hides inside other processes |
| Copying Edge's credential databases | **Credential theft** |
| Windows Event Log tampering | Covering tracks |

**3. One indicator was noise**

"Kerberoasting / excessive SPN ticket requests" can't happen on a workgroup machine with no domain controller. I didn't let that indicator widen the scope.

**4. PUP or malware?**

This case looked like the [OneBrowser case](onebrowser-updater-pup-true-positive.md) at first. Both installed their own Chromium browser and persisted with scheduled tasks. The difference was **credential database access and log tampering**. That moves it from unwanted software to an infostealer.

## Verdict & Reasoning

**True Positive: infostealer.** Attribution to a known malvertising operation, a revoked certificate, and behaviors that go well past adware: stealing browser credentials and tampering with logs.

## Accepted Risk

Because of the process hollowing and log tampering, a clean verification pass is weaker evidence than usual. A reimage is the stronger option after this kind of malware. Cleaning in place means accepting some residual risk.

## Response / Disposition

- Verdict set to True Positive; threat killed and quarantined
- Malware and persistence removed from all profiles
- Credential resets and session revocation escalated
- Policy, telemetry, and alert-notification gaps sent to a separate SentinelOne configuration review

### Remediation

1. Killed and quarantined the threat in SentinelOne.
2. Ran a reusable Datto RMM PowerShell component, **Remove App By Name Pattern - All Profiles**, under SYSTEM with the component variable `AppPatterns = AceLauncher`. It sweeps every user profile (loading `NTUSER.DAT` and `UsrClass.dat` for users who aren't logged in) and removes matching processes, scheduled tasks, Run keys, Software and Uninstall keys, COM and file-association keys, folders and shortcuts, then sweeps again to verify.

Removed on this endpoint:

| Artifact | Detail |
|---|---|
| Scheduled tasks (4) | `\AceLauncher Browser`, `\AceLauncher Browser Nightly Update`, `\AceLauncher Statistics`, `\AceLauncher Wakeup` |
| Registry | Per-user `Software\AceLauncher`, `Software\AceLauncherUpdater`, Uninstall key, one COM CLSID |
| File associations | `ChromiumHTM`, `ChromiumPDF`, `chromium` (the bundled browser) |
| Folders | `AceLauncher`, `AceLauncherAutoUpdate`, `AceLauncherDock` under `%LocalAppData%` |

There was no Run key on this host, so this variant persisted only through scheduled tasks. A second pass with `AceLauncher,Ace Launcher` found nothing left.

3. Credential follow-up was handed to management to coordinate with the client:
   - Reset passwords saved in Edge and Chrome, **from a clean device**
   - Revoke Microsoft 365 sessions, because stolen session cookies get around MFA
   - Set the default browser and PDF reader again

## Lessons Learned

- **"Unmitigated" on a Detect policy means the threat is still running.** Every day unassigned is another day of possible credential theft.
- **Protect mode isn't enough by itself.** With the default "Suspicious = Detect" setting, this threat still wouldn't have been stopped, because SentinelOne rated it Suspicious, not Malicious.
- **Admin rights don't matter for per-user malware.** Every artifact lived in `%LocalAppData%`, HKCU, and user-context tasks. Nothing triggered UAC, so the privilege management tool never had anything to step in on.
- **Validate your hunting data first.** Event Search can return nothing because telemetry is missing, not because the environment is clean. Check that a query returns the known infected host before trusting an empty result.
- **Watch the time filter.** "This week" on a Monday only covers that morning.
- **Credential access is the line between PUP and malware.** Shared traits like a bundled browser and scheduled tasks don't decide the verdict; what the software takes does.
