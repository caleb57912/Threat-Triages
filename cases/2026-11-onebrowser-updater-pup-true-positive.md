# OneBrowser Updater: Browser Hijacker Removed Across All Profiles

**Date:** November 2026
**Tooling:** SentinelOne EDR (Reputation engine), VirusTotal, Datto RMM (PowerShell components)
**Detection type:** Static / reputation
**Initial classification:** Malicious, Ransomware (automatically killed and quarantined)
**Verdict:** True Positive: potentially unwanted program (browser hijacker), not ransomware

## Alert Overview

SentinelOne's Reputation engine flagged `OneBUpdateService.exe` running from `%LocalAppData%\OB\OneBUpdate\` on a business desktop. It killed the process and quarantined the file. The kill succeeded, so the updater was actually running, not just sitting on disk.

The "Ransomware" label made the alert look urgent. The real question was what the file belonged to and whether quarantining one updater binary was enough.

## Environment (generalized)

- Windows business desktop
- Managed through Datto RMM; remediation ran remotely as SYSTEM

## Investigation

**1. Identifying the software**
The file is the updater and persistence piece of **OneBrowser** ("OB Browser"), a Chromium-based browser hijacker. Other vendors classify it as a PUP (Malwarebytes: `PUP.Optional.OBBrowser`; Gridinsoft: `PUP.Win32.OneBrowser`). The publisher in the file matched public sandbox reports of OneBrowser installers.

**2. Signed or not?**
VirusTotal tagged the file "signed" with roughly 30 of 70 engines detecting it. SentinelOne reported it as **Not Signed**. That means the file carries a certificate SentinelOne doesn't trust. "Signed" on VirusTotal is not a reason to trust it.

**3. Classification**
The "Ransomware" category came from the reputation lookup. There was no encryption, ransom note, or shadow-copy deletion. It's unwanted software that hijacks the browser, not ransomware.

**4. Scope**
The console showed the same hash on **more than one endpoint over several months**. It wasn't a one-off.

**5. Was quarantine enough?**
No. The rest of the browser was still installed, and it could download a new updater. The install needed to be removed.

## Verdict & Reasoning

**True Positive for a PUP.** The file matches a known browser hijacker family, has an untrusted signature, and was running with persistence. The ransomware label was an artifact of the reputation category.

## Remediation

I wrote a PowerShell removal script and ran it as a Datto RMM component under SYSTEM. It cleans **every user profile**, loading the registry hive of any user who isn't logged in.

What it found and removed on this endpoint:

| Artifact | Detail |
|---|---|
| Browser install | Full per-user Chromium-based browser in `%LocalAppData%\OB` (about 90 files, ~340 MB) |
| Persistence | Root-level scheduled task `\OneBUpdate` that launched the updater (no Windows service) |
| Registry | Per-user `Uninstall\OB` key, `HKCU\Software\OneBrowser`, `HKCU\Software\OB` |
| Shortcuts | Start Menu shortcut |

The script's verification step reported nothing left.

## Accepted Risk

The browser may have changed the user's default browser or search settings. Those were left for a check with the user rather than reset by script.

## Response / Disposition

- Verdict set to True Positive; no restore, no exclusion
- Browser and persistence removed from the endpoint
- The same component queued for the other endpoint with this hash
- Browser defaults to be checked with the user

## Lessons Learned

- **Quarantining the updater isn't removing the program.** For PUP browsers, the updater is just one piece. The browser can fetch it again.
- **Per-user installs need per-user cleanup.** Running as SYSTEM only reaches the SYSTEM profile unless the script loads every user's hive.
- **Reputation categories aren't behavior.** "Ransomware" was a label, not an observation. Match the verdict to what the software actually does.
- **Check the RMM component's script type.** It was first left on Batch, so `cmd.exe` tried to run the PowerShell and failed with `-eq was unexpected at this time`.
