# SentinelOne Suspicious File Runbook

Runbook for SentinelOne "Suspicious threat" alerts on a document (.pdf, Office, .html, .one, zipped document). Work the steps in order and post a step note to the ticket after each one. The Datto RMM component it uses is in [Appendix B](#appendix-b-datto-rmm-component).

**Ground rules**

- Never open the file. Never upload it to VirusTotal; search by hash only.
- Analyze retrieved files only in Windows Sandbox (network and clipboard off). Never extract them into OneDrive or Dropbox folders.
- Hash exclusions only, never path.
- Alert email times are UTC; the S1 console shows local time.

## Step 1: Record the alert

From the S1 threat page, record: endpoint, user, file name, path, SHA1 and SHA256, engine, confidence, indicator, mitigation status, originating process, and other endpoints with the same hash.

If the threat is Unmitigated, run the Step 2 component first, then quarantine.

## Step 2: Find the source

Run the Datto RMM component **S1 Triage - Get Download Source (Zone.Identifier + Edge History)**.

- TargetUser: the profile folder name from the S1 path (`C:\Users\<this part>`)
- FileName: the file name from the alert

| Output shows | Means |
| --- | --- |
| chatgpt.com as Downloaded from, or a chatgpt.com/c/ URL in the Edge record | User generated the file in ChatGPT |
| A webmail URL (outlook.office.com, mail.google.com) | Email attachment: search INKY for the sender |
| An unknown or newly registered domain | Likely lure: treat as suspicious |
| File "Not found" | Already quarantined: use the Edge record |
| No Edge record | Not an Edge download: check INKY, OneDrive or Teams |

If it came by email, record from INKY: sender, domain, SPF/DKIM/DMARC result, and other recipients.

## Step 3: Check the file

1. VirusTotal: search the SHA256 (no upload). "Not found" is normal for new or user-made files.
2. S1 threat > Retrieve file. Save the zip to `C:\Analysis\In` and extract it with 7-Zip.
3. In Windows Sandbox, run the PDF check ([Appendix A](#appendix-a-pdf-check-windows-sandbox)). Confirm the "File read" line shows the file's size.
4. Delete everything in `C:\Analysis\In` when done.

| Result | Means |
| --- | --- |
| JavaScript, JS, OpenAction, AA or Launch above 0 | Runs code when opened: True Positive |
| EmbeddedFile 1, attached name "Content Credentials", C2PA_Manifest 1+ | Provenance label from ChatGPT or Adobe: benign |
| Embedded file with any other name | Possible payload: escalate |
| Links to unrelated or new domains | Phishing lure: True Positive |
| Links that match the content and the user's browsing | Normal |

## Step 4: Check for execution

Open Event Search from the alert's link, paste this query, and set the time range from detection to now:

```
endpoint.name = '<endpoint>' (tgt.file.path contains '<file keyword>' or src.process.cmdline contains '<file keyword>' or tgt.process.cmdline contains '<file keyword>')
```

Compromised if a process opened the file and then cmd, powershell, mshta, wscript or rundll32 ran, or new .exe, .js or .lnk files appeared. If Event Search is down, note it; you can still close as False Positive when Step 3 shows no active content.

## Step 5: Verdict

| Found | Verdict | Severity |
| --- | --- | --- |
| Execution after opening | True Positive, endpoint compromised | Critical: escalate |
| User clicked a link and reached a login page | True Positive, account compromise | High |
| Active content or lure links, not opened | True Positive, not executed | Medium |
| Known source (user-made or confirmed sender), detection explained, no active content | False Positive | Low |

If unsure, take the higher row.

## Step 6: Respond

**False Positive**

1. Analyst verdict > False Positive, on every alert instance.
2. Actions > Un-quarantine, if the user needs the file.
3. Actions > Add to Exclusions, only if the file will come back (OneDrive or Dropbox sync): Hash (SHA1), site scope, Windows, description "FP - [reason], ticket [number]".
4. Incident > Resolved. Confirm no new alert after sync.

**True Positive**

1. Quarantine and blocklist the SHA256 at site scope.
2. Delete other copies: OneDrive or Dropbox cloud and recycle bin, other endpoints. For email, purge it in INKY and block the sender.
3. Link clicked: reset the password, revoke sessions, and check MFA methods, inbox rules and OAuth apps.
4. Executed: network-quarantine the endpoint, escalate, and run the S1 full disk scan component.
5. Analyst verdict > True Positive, incident > Resolved.

## Step 7: Close out

The step notes are the tech summary. Add the client and boss summaries, then close the ticket.

**Step note (plain text)**

```
STEP [n] - [TITLE]
------------------
[Field]: [value]

FINDINGS
- [what the evidence shows]

ACTION
- [what you did] at [time, time zone]
```

**Client summary** (for the client's point of contact, no jargon)

```
Hi [contact],

On [date], our security software flagged [file, in plain words] on [user]'s computer. We checked it and [it was safe / it was harmful and we removed it]. [What we did.] [No action is needed on your end / what they need to do.]

Thanks,
[tech]
```

**Boss summary** (plain language, 3 to 4 sentences)

```
[Client] - [User]'s computer flagged [what] on [date]. [Verdict] because [main reason]. Impact: [none / what]. Actions: [what we did].
```

## Traps

| Wrong | Why |
| --- | --- |
| "No VirusTotal record, so it's malicious." | New or user-made files have no record. Not evidence either way. |
| "An embedded file is a payload." | Check the name. "Content Credentials" is a C2PA label. |
| "All counts are 0, so it's clean." | Check "File read" first. 0 bytes means nothing was checked. |
| "Quarantine, then find the source." | Quarantine removes the download stamp. Run the component first. |
| "Quarantined, so it's done." | OneDrive and Dropbox re-sync it; other recipients still have the email. |
| "A real company name means a real email." | Attackers use real names on purpose. |

## Appendix A: PDF check (Windows Sandbox)

Fill in the one line marked FILL IN, then paste the whole block. It stops if the path is wrong.

```powershell
& {
$PdfPath = 'C:\Analysis\<FILL IN: S1 ZIP FOLDER NAME>\<FILL IN: FILE NAME>.pdf'
if ($PdfPath -match '[<>]' -or -not (Test-Path -LiteralPath $PdfPath)) { Write-Host "STOP: set `$PdfPath (line 2) to the extracted PDF's full path." -ForegroundColor Red; return }
$Raw = [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($PdfPath))
"File read: $PdfPath ($($Raw.Length) bytes)"
'/JavaScript','/JS','/OpenAction','/AA','/Launch','/EmbeddedFile','/Filespec','/URI','/XFA','/RichMedia' | ForEach-Object { [pscustomobject]@{ Keyword = $_; Count = ([regex]::Matches($Raw, [regex]::Escape($_) + '(?![A-Za-z])')).Count } } | Format-Table -AutoSize | Out-String
[regex]::Matches($Raw, '/(?:UF|F)\s*\(([^)]*)\)') | ForEach-Object { "Attached file name: $($_.Groups[1].Value)" } | Select-Object -Unique
[regex]::Matches($Raw, '/URI\s*\(([^)]*)\)') | ForEach-Object { "Link: $($_.Groups[1].Value)" } | Select-Object -Unique
"C2PA_Manifest: $(([regex]::Matches($Raw,'C2PA_Manifest')).Count)"
}
```

## Appendix B: Datto RMM component

**Name:** S1 Triage - Get Download Source (Zone.Identifier + Edge History)

**Description:** Finds a file by name in a user's profile and shows its details and Zone.Identifier stream (HostUrl, ReferrerUrl), then searches every Edge profile's history for URLs stored near that file name. Finds a download's source URL and referring page, before or after quarantine. Read-only; copies the Edge history database to Temp and removes the copy.

| Variable | Type | Value |
| --- | --- | --- |
| TargetUser | String | User profile folder name exactly as it appears under `C:\Users\` |
| FileName | String | File name only, with extension, no path |

```powershell
$TargetUser = $env:TargetUser
$FileName = $env:FileName
$UserDir = "C:\Users\$TargetUser"
"=== FILE ON DISK ==="
$Files = Get-ChildItem -LiteralPath $UserDir -Recurse -Filter $FileName -File -Force -ErrorAction SilentlyContinue
if (-not $Files) { "Not found (quarantined or deleted)" }
foreach ($F in $Files) {
    $Z = @{}
    Get-Content -LiteralPath $F.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue | ForEach-Object { if ($_ -match '^(\w+)=(.*)$') { $Z[$Matches[1]] = $Matches[2] } }
    $Zone = switch ($Z.ZoneId) { '3' { 'Internet' } '2' { 'Trusted' } '1' { 'Intranet' } '0' { 'Local' } default { 'No download stamp' } }
    "Path:             $($F.FullName)"
    "Size (bytes):     $($F.Length)"
    "Created:          $($F.CreationTime)"
    "Zone:             $Zone"
    "Downloaded from:  $($Z.HostUrl)"
    "Linked from page: $($Z.ReferrerUrl)"
    ""
}
"=== EDGE DOWNLOAD RECORD ==="
Get-ChildItem "$UserDir\AppData\Local\Microsoft\Edge\User Data\*\History" -ErrorAction SilentlyContinue | ForEach-Object {
    $Tmp = "$env:TEMP\EdgeHist_$([guid]::NewGuid()).db"
    Copy-Item -LiteralPath $_.FullName -Destination $Tmp -Force
    $Text = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($Tmp))
    Remove-Item $Tmp -Force
    $Hits = [regex]::Matches($Text, [regex]::Escape("\$FileName"))
    "Edge profile: $($_.Directory.Name)"
    if ($Hits.Count -eq 0) { "  No download record for this file" } else {
        $Hits | ForEach-Object { $Chunk = $Text.Substring($_.Index, [Math]::Min(1000, $Text.Length - $_.Index)); $Mime = [regex]::Match($Chunk, '(application|image|text|video|audio)/[\w.+-]+'); if ($Mime.Success) { $Chunk.Substring(0, $Mime.Index) } else { $Chunk } } | ForEach-Object { [regex]::Matches($_, 'https?://[\x21-\x7E]+?(?=https?://|[^\x21-\x7E]|$)') | ForEach-Object Value } | Select-Object -Unique | ForEach-Object { "  $_" }
    }
    ""
}
```
