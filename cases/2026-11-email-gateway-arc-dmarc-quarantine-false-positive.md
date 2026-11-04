# Legitimate Vendor Email Quarantined: DMARC Fail Explained by ARC

**Date:** November 2026
**Tooling:** INKY (third-party email security), Microsoft 365 / Exchange Online, Microsoft Defender for Office 365 (quarantine), Exchange Online PowerShell
**Detection type:** Policy (user-level sender block in the gateway) enforced through an Exchange transport rule
**Initial classification:** Quarantined; Microsoft 365 reported DMARC fail, DKIM fail, SPF permerror
**Verdict:** False Positive. Root cause: a user's personal block on a legitimate vendor address in the gateway.

## Alert Overview

A user reported a missing reply from an external hospitality vendor in an ongoing booking thread. The message was in Microsoft 365 quarantine under a transport rule that enforces the email security gateway's verdict. The gateway labeled the sender as blocked.

The quarantine details in Microsoft 365 made it look worse than that:

- **DMARC:** Fail
- **DKIM:** Fail
- **SPF:** Permanent error
- **Composite authentication:** Pass
- **Threats:** None

A DMARC failure on an external sender looks like spoofing. Two questions needed answers: were the authentication failures real, and where was the block coming from?

## Environment (generalized)

- Microsoft 365 tenant with a third-party inline email security gateway
- Mail flow: **Internet → Microsoft 365 → gateway → back to Microsoft 365 → mailbox**
- A transport rule quarantines messages based on headers the gateway stamps
- The vendor sends personal mail through Google Workspace and marketing through a bulk email service provider (ESP), both from the **same address**

## Investigation

### Part 1: Authentication

**1. Rebuilding the mail path from the headers**

Reading the `Received` and `ARC-*` headers from the bottom up showed four hops, each with its own ARC instance (`i=`):

| ARC instance | Hop | Authentication seen at that hop |
|---|---|---|
| i=1 | Sender's Gmail → Google outbound | Original DKIM signature applied by the sender's domain |
| i=2 | Google → Microsoft 365 (first pass) | SPF pass, DKIM pass, DMARC pass, `compauth=pass reason=100`, SCL 1 |
| i=3 | Microsoft 365 → gateway | SPF, DKIM, DMARC all pass; gateway modifies the message and decides to quarantine |
| i=4 | Gateway → Microsoft 365 (second pass) | SPF permerror, DKIM fail, DMARC fail, `compauth=pass reason=130` |

The message was fully authenticated when it first arrived. All of the failures showed up only after the gateway hop.

**2. Why DKIM failed**

The second pass reported `dkim=fail (body hash did not verify)`. The `bh=` (body hash) value in the ARC message signatures changed between i=2 and i=3. The gateway's headers showed it sanitized the HTML and added a warning banner. Changing the body breaks the sender's original DKIM signature.

**3. Why SPF returned a permanent error**

On the second pass Microsoft 365 checked SPF against the gateway's relay IP, not Google's. The `Received-SPF` header said the sender's domain *"used an invalid SPF mechanism."*

SPF is evaluated left to right and stops at the first match. On the first pass, Google's IP matched an early include, so SPF passed before the evaluator reached the broken part of the record. The gateway's IP matched nothing, so evaluation continued into the invalid mechanism and returned permerror.

So the sender's domain really does have a malformed SPF record. Their mail only gets past it because Google's servers match before the error is reached.

**4. Why composite authentication still passed**

`compauth=pass reason=130` means **the ARC result overrode the DMARC failure.** The i=4 results showed Microsoft 365 taking the SPF, DKIM, and DMARC pass results from ARC instance 3, the gateway's seal. The ARC chain validated (`cv=pass`) and the gateway is a trusted sealer, so Microsoft 365 accepted the gateway's statement that the message passed authentication when it arrived.

**5. Where the quarantine actually came from**

- Microsoft's own filtering on the first pass: SCL 1, not spam
- The gateway's headers: spam confidence 10 (maximum), quarantine flag set, delivered to the admin quarantine
- The gateway's phishing score was low while its spam confidence was at the maximum. That pattern fits a block-list policy, not a phishing detection.
- On the final hop, Microsoft 365 marked the message as spam before content filtering (`SFV:SKS`). That's the transport rule enforcing the gateway's verdict.

### Part 2: Finding the block

**6. Ruling out each layer**

| Layer | Check | Result |
|---|---|---|
| Gateway message view | Verdict banner | "Sender has been **manually blocked**" |
| Gateway message view | Allow/Block Lists tab | Empty; it only shows actions taken *from* that message |
| Other recipients on the thread | Gateway message search | Delivered, so the block was specific to one user |
| Outlook Junk Email blocked senders | `Get-MailboxJunkEmailConfiguration` | No match |
| Gateway user profile | Personal block list | **Sender address found**, the root cause |

Checking whether the other recipients got their copies was the fastest way to tell an org-level block from a per-user one.

**7. Scope: other messages caught by the same block**

A search by sender found more quarantined messages from the same vendor to the same user, going back about four weeks. Two had been released before without anyone tracing the cause:

| Message | First-pass auth | Second-pass auth | Composite auth | Notes |
|---|---|---|---|---|
| Thread reply (Google Workspace) | All pass | SPF permerror, DKIM fail, DMARC fail | **Pass** (reason 130, ARC) | The original ticket |
| Calendar invite (Google Calendar) | All pass | SPF permerror, **DKIM pass, DMARC pass** | Pass | The body was not modified, so DKIM survived. DMARC needs only one aligned pass. |
| Marketing newsletter (ESP) | SPF pass (ESP IP), DKIM pass (`d=` vendor domain), DMARC pass, `compauth=pass reason=100` | SPF softfail, DKIM fail, DMARC fail | **Fail** (reason 001), labeled "Spoof external domain" | **No ARC headers** on this message, so nothing could override the failure |

The newsletter was released before its headers were reviewed, and it looked dangerous at first: an ESP envelope sender, a spoof detection, and composite authentication failing. The full headers showed the vendor had set up DKIM for its own domain with the ESP and everything passed at the first hop. The spoof label came only from the gateway breaking DKIM on a message it hadn't ARC-sealed.

**8. Probable origin of the block**

The vendor uses the same address for newsletters and for real correspondence. The most likely story is that the user blocked the newsletters, and the block also caught the vendor's replies about an active booking.

## Verdict & Reasoning

**False Positive.** Every message was fully authenticated at the first hop. The failures shown at the last hop came from the gateway changing messages and relaying them from its own IPs. The quarantines were caused by a user's personal block, not by any detection of malicious content.

## Accepted Risk

The newsletter was released before its headers were reviewed. Review afterwards confirmed it was authenticated at the source, came from a known ESP campaign with a valid one-click unsubscribe, and pointed its reply address at the real sender, so no cleanup was needed. If it had been bad, the response would have been to purge it from the mailbox (Explorer → Take action, or Compliance Search purge) and check URL clicks.

## Response / Disposition

- Removed the sender from the user's personal block list in the gateway
- Released the legitimate held messages
- Advised the user to unsubscribe from unwanted newsletters instead of blocking a sender they also do business with
- Recommended telling the vendor their SPF record has an invalid mechanism
- Raised the inconsistent ARC sealing with the gateway vendor. Unsealed messages that the gateway modifies show up as spoofs in Microsoft 365.

## Lessons Learned

- **Don't stop at "DMARC fail."** With a gateway that changes messages, the last hop's authentication results describe the gateway, not the sender. Find the first-pass `Authentication-Results-Original` / `ARC-Authentication-Results i=2` before judging.
- **Read headers bottom-up and follow the ARC instances.** Each `i=` shows what authentication looked like at that point in the path.
- **Learn the `compauth` reason codes.** `100` means explicit pass, `130` means ARC overrode a DMARC failure, and `001` means implicit fail.
- **ARC only helps when it's applied.** One gateway, two messages: the sealed one passed composite auth and the unsealed one was flagged as a spoof.
- **SPF stops at the first match.** A broken record can pass for one sending IP and permerror for another.
- **DMARC needs only one aligned pass.** If the gateway leaves the body alone, as it did with the calendar invite, DKIM survives and DMARC passes even with SPF broken.
- **Separate who made the decision from who enforced it.** Microsoft quarantined the messages, but the verdict came from the gateway's policy.
- **Check other recipients first.** It immediately tells a per-user block from an org-wide one.
- **Trace the cause before releasing repeat quarantines.** Earlier releases fixed the symptom while the block kept catching new mail.
- **Review before release.** Read the headers first, even for a sender who looks familiar.
- **Exchange Online PowerShell from a technician workstation:** an elevated session under a different local admin breaks WAM sign-in, old PowerShellGet 1.0.0.1 needs `-AllowClobber`, and a Documents folder redirected to a sync client can break module loading. A normal user session with `Import-Module` avoided all three.
