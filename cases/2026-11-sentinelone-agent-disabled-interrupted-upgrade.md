# SentinelOne Agent Left Disabled by an Interrupted Upgrade

**Date:** November 2026
**Tooling:** SentinelOne EDR, Datto RMM (PowerShell components), Windows Event Logs
**Detection type:** Agent health (EDR service stopped)
**Initial classification:** Possible EDR tampering
**Verdict:** Benign: no tampering. Agent failure caused by an interrupted upgrade

## Alert Overview

A managed endpoint showed the SentinelOne agent as stopped. A stopped EDR agent is always worth a close look, because disabling EDR is one of the first things an attacker does after getting admin rights. Two details raised the stakes:

- The `SentinelAgent` and `SentinelHelperService` services were stopped **and set to Disabled**.
- `sentinelctl status` reported **Self-Protection: Off** and **SentinelAgent is not loaded**.

The device had been without active EDR protection for about three days.

## Environment (generalized)

- Windows 11 endpoint (24H2 build)
- Workgroup (non-domain) business device
- Managed through an RMM; all investigation and remediation ran remotely as SYSTEM

## Investigation

I wrote a PowerShell RMM component to collect everything in one pass: service state and start type, `sentinelctl status`, Service Control Manager events, shutdown/reboot events, application crash and WER events, MsiInstaller events, Security log process/service creation, and the SentinelOne Operational log. Each finding fed an automatic "probable cause" summary.

**1. Service state**
Both services were Disabled with exit code 1077, which means nothing had tried to start them since the last boot. That ruled out a crash loop: they were never started at all.

**2. Rebuilding the timeline**
Correlating four logs gave a clear sequence:

| Time | Source | Event |
|---|---|---|
| 02:25 | System 1074 | User-initiated restart |
| 02:30:03 | S1 Operational | Agent starts normally in Full mode |
| 02:30:52 | S1 Operational | `unprotect_by_approved_process` (installer turning off self-protection) |
| 02:30:52 | System 7040 | SentinelAgent start type changed Auto → Disabled |
| 02:31:09 | S1 Operational | `wsc_unregister` (agent removed from Windows Security Center) |
| 02:32:38 | System 1074 | **TrustedInstaller forces an OS-upgrade restart** |
| 02:32:49–55 | S1 Operational | `unload` commands; the last one fails |
| 02:32:54 | System 7040 | SentinelHelperService changed Manual → Disabled |
| 02:34:05–09 | S1 Operational | Post-reboot `unprotect` and `apply_config` both fail (-1) |
| 02:34:13 | MsiInstaller 1035 / 11729 | **Agent reconfiguration failed: 1603** |

**3. Who made the changes?**
Every change came from SentinelOne's own approved installer process. There was nothing unexpected in the Security log, no unknown `sentinelctl` use, and no crash or WER events. The console's activity log confirmed that an agent upgrade had been running at that time.

**4. Why it couldn't recover on its own**
An S1 upgrade disables protection and services first, swaps the files, and then turns everything back on. A Windows Update restart landed in the middle of that process. After the reboot the installer's remaining steps failed, and the agent was left in its "mid-upgrade" state with nothing to finish the job.

## Verdict & Reasoning

**Benign, but a real protection gap.** The timeline, the approved-process markers, and the console's activity log all show a vendor upgrade interrupted by an OS-update reboot. No attacker tradecraft appeared: no outside process touched the services, no unauthorized commands ran, and nothing tried to stop S1 before the installer started.

## Remediation

Getting the agent back took several steps, and the dead ends were useful:

| Attempt | Result | Why |
|---|---|---|
| `Set-Service` / `Start-Service` | Access denied | S1's driver still protects its service configuration |
| `sentinelctl load` | Exit -1 | `load` can't start services that are set to Disabled |
| Standard reinstall component | Installer exit **1000** | Same version already installed, so it did nothing |
| Set `Start` values directly in `HKLM\SYSTEM\CurrentControlSet\Services` (Agent = 2, Helper = 3), then reboot | **Worked** | Self-protection was already off, so the registry write wasn't blocked |

After the reboot, the agent loaded and a repair ran through the full installer sequence. This time it finished: the MSI logged "Configuration completed successfully." I then re-enabled self-protection with `sentinelctl protect` and checked the final state:

- All S1 services running with correct start types (Agent Auto, Helper Manual)
- SentinelAgent loaded and **running as PPL**
- Self-Protection **On**
- Agent connected and registered in the console

## Accepted Risk

- The MSI logged a deferred restart after the repair. The agent reported no reboot required and was fully protected, so the reboot was scheduled for a convenient time instead of forced.
- The S1 log also showed a passphrase-validated uninstall attempt during the outage window. It did not complete, but it should be confirmed with the support team. An uninstall with a valid passphrase is exactly what an attacker with console access would try.

## Response / Disposition

- Agent restored and verified healthy; self-protection back on
- Pending Windows Installer reboot scheduled
- Recommended an RMM monitor that alerts when the S1 services are not running **or** have a Disabled start type, so a silent failure like this is caught in hours instead of days
- Recommended keeping agent upgrades and OS update reboots in separate maintenance windows

## Lessons Learned

- **"Stopped" and "Disabled" mean different things.** Exit code 1077 plus a Disabled start type points to a configuration change. Checking 7040 events tells you who changed it.
- **Build the timeline across logs.** No single log explained the problem. System, MsiInstaller, and the S1 Operational log only told the story together.
- **Approved-process markers matter.** `unprotect_by_approved_process` and `wsc_unregister` are installer steps, not attacker activity. Knowing the vendor's normal upgrade sequence made the verdict quick.
- **A reinstall isn't always a repair.** Same-version installers often refuse to run. Read the exit code instead of assuming the script fixed anything.
- **Self-protection and PPL are separate controls.** PPL protects the running process; S1 anti-tamper protects its files, registry keys, and services. The fix worked because the anti-tamper layer was already down.
- **Treat EDR health as a security signal.** A disabled agent is harmless here, but monitoring for it is what turns a three-day gap into a same-day ticket.
