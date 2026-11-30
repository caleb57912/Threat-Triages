# Fake PDF Utility Caught by Reputation Before It Ran

**Date:** November 2026
**Tooling:** SentinelOne EDR (Reputation engine, Deep Visibility), OneDrive
**Detection type:** Static / reputation
**Initial classification:** Malicious, Ransomware (automatically killed and quarantined)
**Verdict:** True Positive: fake PDF tool from a malvertising campaign, delivered but never run

## Alert Overview

SentinelOne's Reputation engine flagged an executable named like `PDFSparkWare_<random digits>.exe` in a user's Downloads folder on a business laptop. It killed and quarantined the file automatically. Four alerts for the same file fired within two seconds, and the parent process was `OneDrive.exe`. That combination looked strange at first: was OneDrive itself doing something?

## Environment (generalized)

- Windows business laptop
- The user's Downloads folder is redirected to and synced with OneDrive

## Investigation

**1. Why OneDrive was the parent process**
The Downloads folder syncs to OneDrive. When the file was written to disk, OneDrive was the process that wrote it. Each time SentinelOne quarantined the local copy, OneDrive saw a missing file and downloaded it again from the cloud, which caused the next alert. That's the four alerts in two seconds. OneDrive wasn't compromised. It was syncing.

**2. Confidence level**
This was a Reputation detection at **Malicious** confidence, not a Suspicious behavioral detection. The verdict came from the file's identity, not from a heuristic about what it did.

**3. Signer and naming**
- The file named a publisher (a company with "Crypto" in its name), but its **signature failed verification**.
- A crypto company publishing a PDF tool makes no sense.
- A product name plus a random number in the filename is the pattern used by the fake PDF tool malvertising campaigns (TamperedChef / AppSuite-style): search ads for "free PDF editor" that lead to installers which later turn on malicious features.

**4. Did it run?**
Deep Visibility showed **no process events** for the hash. The file reached the disk but was never executed.

**5. Business need**
There was no business reason for a loose executable in Downloads from an unknown publisher.

## Verdict & Reasoning

**True Positive.** A Malicious-confidence reputation hit, an invalid signature, a publisher that doesn't fit the product, and a filename pattern matching a known malvertising campaign. Deep Visibility confirmed it never ran, so nothing beyond the file itself needed cleaning up.

## Accepted Risk

The investigation relied on Deep Visibility showing no execution. If telemetry for the endpoint had been incomplete, the "never ran" conclusion would be weaker. (A later case showed that telemetry gaps happen, so it's worth confirming the query returns other activity from the same host.)

## Response / Disposition

- Verdict set to True Positive; no restore, no exclusion
- **Deleted the copy in OneDrive**, including the recycle bin, so it couldn't sync back down again
- Showed the user how to recognize fake software download ads and get tools from the vendor's own site

## Lessons Learned

- **Know your sync clients.** OneDrive as the parent process with repeated alerts is the sync loop, not an attack. Quarantining locally isn't enough when the file lives in the cloud.
- **Reputation at Malicious confidence carries more weight** than a behavioral Suspicious alert. Treat the two differently.
- **Check whether it ran.** "Delivered but not executed" changes the response from incident cleanup to deleting a file and coaching a user.
- **Publisher vs. product mismatch** is a cheap and reliable tell for fake utilities.
