# "Critical Ransomware" Alert That Was a Blocklisted Data-Harvesting App

- **Tooling:** SentinelOne EDR, Datto RMM
- **Detection type:** Static (User-Defined Blocklist), found by an on-demand scan
- **Initial classification:** Ransomware, Malicious confidence, Critical severity
- **Verdict:** True Positive (PUA, data harvesting), not ransomware

## Alert Overview

SentinelOne raised a Critical alert classified as **Ransomware** for `ZoomInfoContactContributor.exe`. An on-demand scan found the file in an archived OneDrive backup folder under the user's profile. The agent killed and quarantined it automatically under a Protect policy.

A Critical ransomware label on a client laptop normally means an incident. The detail that changed the picture was the detection engine: **User-Defined Blocklist**, not Static AI or Behavioral AI.

## Environment (generalized)

- Windows 11 laptop, single user, managed through RMM
- SentinelOne agent in Protect mode
- User profile carried an archived `.bak` copy of an old OneDrive folder from a device migration

## Investigation

1. **Detection engine.** The file's hash had already been added to the account's blocklist. On a blocklist hit, the classification is whatever the person who created the entry chose, so the "Ransomware" label was a human label, not SentinelOne's analysis.
2. **Execution telemetry.** No process tree, no command line, no behavioral indicators. The file was only found on disk.
3. **Location.** The file sat in `Archive\OneDrive - <org>.bak\...\Downloads\`, an old download carried over during a device migration.
4. **Repeat alerts.** The instance panel showed several alerts months apart and rolled them up as more than one laptop and site. Every instance was actually on this one device: each scan found the same file in the archive again.
5. **File identity.** The file is ZoomInfo Contact Contributor, a real vendor app that reads Outlook contacts and email signatures and uploads them to ZoomInfo in exchange for free database access. Public sandbox runs hit an `ET ADWARE_PUP` signature, show it dropping a `coordinator.exe` with bundled Python modules, and contacting a domain rated malicious. Malware repositories tag it as adware.
6. **Signing.** Publisher metadata named the vendor, but SentinelOne reported Not Signed, most likely an expired or revoked certificate.
7. **Install check.** Quarantine removes the file, not anything it may have installed. I ran a reusable RMM component that sweeps every user profile for processes, scheduled tasks, registry keys and folders matching a name pattern (`ZoomInfo`, `Contact Contributor`, `coordinator`). It found nothing.

## Verdict & Reasoning

**True positive, PUA (data harvesting), not ransomware.** The hash was blocklisted for a valid reason: the app exfiltrates contact data by design. It was blocklisted under the wrong label. There was no execution, no install, and no spread.

## Accepted Risk

- The file's history before the migration can't be traced. Acceptable: the profile-wide sweep showed it was never installed on this device, so no contacts were uploaded from it.

## Response / Disposition

- Agent killed and quarantined the file automatically.
- Ran the profile-wide removal component as a verification sweep: nothing remaining.
- Set the analyst verdict to True Positive with a note that this is a PUA blocklist hit, not ransomware.

## Lessons Learned

- **Read the detection engine first.** Blocklist classifications are human labels, not analysis.
- **A blocklist hit isn't automatically a false positive either.** Find out why the hash was blocked.
- **A real vendor signature doesn't make software wanted.** A legitimate company can ship an app whose business model is collecting data.
- **Instance panel counts are rollups.** Repeat alerts for one file on one device mean it keeps being found again, not that it's spreading.
- **Migration leftovers cause repeat alerts.** Full-disk scans keep finding old downloads in `.bak` archive folders. Cleaning them up cuts the noise.
- **Quarantine isn't remediation.** Keep a profile-wide removal component on hand to confirm a quarantined installer never ran.
