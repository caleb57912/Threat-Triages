# System Optimizer Flagged as Ransomware by Behavioral AI

**Date:** November 2026
**Tooling:** SentinelOne EDR (Behavioral AI, Dynamic detection, Detect-only policy)
**Software:** CCleaner 7 (background service)
**Initial classification:** Ransomware, Suspicious confidence
**Verdict:** False Positive (confirmed with the customer)

## Alert Overview

SentinelOne's Behavioral AI flagged the CCleaner 7 background service running as SYSTEM. The alert summary mapped the activity across almost every MITRE ATT&CK tactic: credential access against browsers and password stores, persistence through scheduled tasks and services, defense evasion, OS credential dumping, Kerberoasting, and BitLocker changes suggesting ransomware.

The triggering event was the process "installing a malicious browser extension by injecting the browser preferences file."

Two details raised the stakes:

- The service binary was reported as **unsigned**.
- The hash had **no public reputation data** (no VirusTotal results).

## Environment (generalized)

- Windows 11 Pro endpoint
- Non-domain (workgroup) machine
- User-owned device; the software was installed by the end user

## Investigation

**1. Process provenance and lifetime**
The service ran from the vendor's standard Program Files install directory, launched by `services.exe` as a registered Windows service. It had been running since system boot, about two weeks before the detection. That pattern fits a persistent installed application, not a freshly dropped or injected payload.

**2. Process tree (storyline)**
Every child process lined up with a documented feature of the product:

| Observed activity | Likely product feature |
|---|---|
| `schtasks.exe` toggling Office Click-to-Run tasks | Performance Optimizer "sleep" mode |
| `armsvc.exe` → AdobeARM → `msiexec.exe` | Software Updater patching Adobe Reader |
| `cmd.exe` → `Dism.exe` → `DismHost.exe` | Windows component store / update cleanup |

**3. What was not there**
No PowerShell or script hosts, no LOLBins (`rundll32`, `regsvr32`, `mshta`), no execution from user-writable paths like AppData or Temp, and no unexpected binaries. None of the classic tradecraft that would back up the ransomware or credential-theft labels appeared.

**4. Indicator export**
The threat export hit SentinelOne's event limit. Every one of the roughly 23,500 indicator rows was the same "Remote Memory Free" event between the service and `services.exe`, firing on a steady ~10-second interval. That regular cadence points to automated service polling. It also meant the export didn't cover the actual detection window, which had to be reviewed separately.

**5. The browser extension trigger**
The product includes a browser plugin manager that enables and disables extensions by editing browser preference files. That is exactly the behavior the detection described.

**6. Challenging the ATT&CK mapping**
Optimizer software touches browser data, credential stores, the registry, services, and scheduled tasks as part of normal operation, so a broad tactic mapping is expected. Kerberoasting does not apply on a non-domain host at all.

## Verdict & Reasoning

**False Positive.** The process tree, process lifetime, and trigger behavior all match legitimate product functionality, and no attacker tradecraft was observed. The customer confirmed the software is in use and expected on the device.

## Accepted Risk

The binary was reported as unsigned, and its hash was not validated against a vendor reference copy. This was accepted because the software was user-installed on a personal device and the customer confirmed its use. On a managed or business-owned device, I would have required hash validation before closing.

## Response / Disposition

- Analyst verdict set to False Positive; resolved with no mitigation
- If detections recur, use a **hash-based** exclusion rather than a path-based one, so a malicious file dropped in the same path is still caught
- Advised downloading software only from the official vendor site and keeping it updated

## Lessons Learned

- **Judge the process tree, not the narrative.** Behavioral AI summaries list every tactic they can map; the storyline shows what actually happened.
- **System utilities are noisy by design.** Cleaners and optimizers legitimately do many things that resemble attacker behavior.
- **Exports can hide the trigger.** When an export hits its event limit, one noisy indicator can crowd out the detection window. Go to the telemetry for that timestamp.
- **Process start time is a quick signal.** A service running since boot is less likely to be a newly delivered payload than one that started minutes before the alert.
- **Know which indicator can flip the verdict.** Here it was the missing signature. Decide up front what would change the outcome, and verify it when the risk warrants it.
- **Confirm with the customer.** A quick check on expected software is a fast, high-value step before closing a behavioral detection.
