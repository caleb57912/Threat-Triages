# "DLL Hijacking" Alert on the RMM Agent Caused by a Leftover Update File

**Date:** November 2026
**Tooling:** SentinelOne EDR (Behavioral AI), Datto RMM (PowerShell components, agent logs)
**Detection type:** Behavioral AI, dynamic ("Application was hijacked by a suspicious DLL")
**Initial classification:** Ransomware, Critical, confidence Suspicious
**Verdict:** False Positive: a vendor-signed copy of an older version of the agent's own service binary, left behind by a previous agent update

## Alert Overview

SentinelOne raised a Critical alert saying the RMM agent's service had been hijacked by a suspicious DLL. An RMM agent runs as SYSTEM on every managed device, so a hijack of it would be a worst-case scenario. Several details made the alert look worse than it was:

- **Process:** `CagService.exe` (Datto RMM agent service), started by `services.exe` as `NT AUTHORITY\SYSTEM`
- **Flagged file:** `<GUID>.update_tempfile` in the agent's install folder, 19 KB
- **Signature field:** "Not Signed," although the publisher and signer were both listed as the RMM vendor
- **Classification:** Ransomware, with 84 indicators
- **Policy:** Detect only, so the alert stayed unmitigated
- The storyline's "last event" time kept updating more than a day later

My first guess was an RMM automation running a PowerShell script. The process tree didn't support that: no `powershell.exe` child and no component package path. The alert was about the agent service itself loading a file.

## Environment (generalized)

- Windows endpoint on a pre-release (Insider) build
- Workgroup (non-domain) device
- Managed through Datto RMM; investigated as an administrator on the device

## Investigation

**1. Was anything new written to the agent folder around the alert?**
I listed every file in the agent folder modified after the alert window, along with its hash and Authenticode status. Only the agent's log files came back. No new executables or DLLs had been written, so this wasn't an agent update happening at that moment.

**2. What was the agent doing at that time?**
The agent's archived log for the day of the alert showed:

| Time | Agent log event |
|---|---|
| All day | Update checks against the vendor's update server, every one returning `Should update: False` |
| All day | Agent version unchanged on every line |
| T−1 min | `AgentEngine` printed its startup info |
| T | **SentinelOne detection** |
| T+80 min | First RMM job of the day (a power-settings component) |

There was no update, no component run, and no PowerShell at the time of the detection. The agent engine started or reloaded about a minute before the alert. Every URL in the log pointed to the vendor's own update server.

**3. Does the flagged file still exist, and where else is it?**
I searched the agent folders and `C:\Windows\Temp` for the SHA256 from the alert. There was one match, the original `.update_tempfile`, still in place. Its **last-write date was weeks before the alert, and a day before SentinelOne was first installed on the device.** It wasn't dropped recently. It had been sitting there since the agent was installed or last updated.

**4. What is the file?**

| Property | Value |
|---|---|
| File header | `MZ` (Windows executable) |
| Authenticode | **Valid** |
| Signer | The RMM vendor |
| Original filename | `CagService.exe` |
| File version | **One minor version behind** the running agent |

It's a genuine, correctly signed copy of the **previous version** of the agent's own service binary. The agent downloaded it for an earlier update and never cleaned it up.

## Verdict & Reasoning

**False positive.** Each piece of evidence points the same way:

- The file is properly signed by the RMM vendor and is the agent's own service binary, one minor version back.
- It existed before the EDR was installed. Nothing new was written when the alert fired.
- The agent log shows normal engine activity right before the detection, with no updates, jobs, or scripts running.
- The process chain (`services.exe` → `CagService.exe`, SYSTEM, default path) is normal.
- All network activity went to the vendor's own infrastructure.

Behavioral AI saw a signed service touching an executable with an unusual extension in its own folder, and that matched its "DLL hijack" pattern. SentinelOne's "Not Signed" result disagreed with Windows, which reported the signature as valid. The likely cause is the non-standard `.update_tempfile` extension, but I haven't confirmed that.

## Accepted Risk

The cause of SentinelOne's "Not Signed" result wasn't confirmed. The on-device Authenticode check, the version info, and the file's age were enough to close the alert.

## Response / Disposition

- Analyst verdict: False Positive
- Remove the leftover `.update_tempfile`. It's an old copy and not the running service. If it's locked, leave it in place and add a **hash-only** exclusion for this one file instead.
- **No path exclusion** for the agent folder. Excluding the whole RMM install path would blind the EDR to the one location where a real RMM compromise would show up.

## Reusable Scripts

All of these were run as Datto RMM components, with variables at the top for the next incident.

**Audit-Folder-Recent-Files-Signatures**: files modified after a point in time, with hash and signature
```powershell
$Path="C:\Program Files (x86)\CentraStage";$Since=[datetime]'<yyyy-MM-dd HH:mm>';Get-ChildItem $Path -File -Recurse -ErrorAction SilentlyContinue | Where-Object {$_.LastWriteTime -gt $Since} | ForEach-Object {$s=Get-AuthenticodeSignature $_.FullName;[pscustomobject]@{Name=$_.FullName;Modified=$_.LastWriteTime;SHA256=(Get-FileHash $_.FullName).Hash;Sig=$s.Status;Signer=$s.SignerCertificate.Subject}} | Format-List
```

**Search-Log-By-Pattern**: pull lines from a vendor log around the alert time
```powershell
$Log="C:\Program Files (x86)\CentraStage\archives\log.<yyyy-MM-dd>.0.txt";$Pattern="update_tempfile|[Uu]pdat|<HH:m>";Select-String -Path $Log -Pattern $Pattern | Select-Object -First 80 | ForEach-Object {$_.Line}
```

**Find-File-By-SHA256**: locate every copy of a flagged hash in a set of folders
```powershell
$Hash='<SHA256>';$Paths="C:\Program Files (x86)\CentraStage","C:\ProgramData\CentraStage","C:\Windows\Temp";$MaxSize=50KB;Get-ChildItem $Paths -File -Recurse -ErrorAction SilentlyContinue | Where-Object {$_.Length -lt $MaxSize} | Where-Object {(Get-FileHash $_.FullName -ErrorAction SilentlyContinue).Hash -eq $Hash} | Select-Object FullName,LastWriteTime
```

**Inspect-File-Identity**: what a file really is, whatever its extension
```powershell
$f="C:\path\to\file";$i=Get-Item $f;$s=Get-AuthenticodeSignature $f;$b=[IO.File]::ReadAllBytes($f)[0..1];[pscustomobject]@{Sig=$s.Status;Signer=$s.SignerCertificate.Subject;Thumbprint=$s.SignerCertificate.Thumbprint;Header=-join[char[]]$b;Created=$i.CreationTime;Modified=$i.LastWriteTime;FileVersion=$i.VersionInfo.FileVersion;Product=$i.VersionInfo.ProductName;OriginalName=$i.VersionInfo.OriginalFilename}
```

## Lessons Learned

- **Read the process tree before going with your first guess.** "The RMM ran a script" was a reasonable hunch, but the tree showed the agent service itself with no script host involved. A different actor means a different investigation.
- **A missing file in a modified-since search doesn't mean the file is gone.** The first search missed the flagged file because it was weeks old. Search by **hash** to find a specific file, not by date.
- **Check when a file was written against when the EDR was installed.** A file older than the EDR's first-seen date can't be a new drop. The EDR is seeing it for the first time.
- **Extensions mean nothing; headers and version info do.** `.update_tempfile` turned out to be a signed `CagService.exe`. `OriginalFilename` and the `MZ` header told me what it was.
- **The EDR's signature field can be wrong.** SentinelOne said "Not Signed," while Authenticode on the device said Valid. Verify signatures on the endpoint before you trust either answer.
- **The vendor's own logs explain the timing.** The agent log narrowed the trigger to an engine start a minute before the alert and ruled out updates and jobs.
- **Keep exclusions narrow on high-value software.** RMM agents are a prime target for attackers. Exclude the hash, never the folder.
