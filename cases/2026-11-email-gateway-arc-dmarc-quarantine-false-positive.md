# Legitimate Vendor Email Quarantined: DMARC Fail Explained by ARC

**Date:** November 2026
**Tooling:** INKY (third-party email security), Microsoft 365 / Exchange Online, Microsoft Defender for Office 365 (quarantine)
**Detection type:** Policy (sender block list) enforced through an Exchange transport rule
**Initial classification:** Quarantined; Microsoft 365 reported DMARC fail, DKIM fail, SPF permerror
**Verdict:** False Positive (legitimate reply in an existing business thread)

## Alert Overview

A user reported a missing reply from an external hospitality vendor in an ongoing booking thread. The message was in Microsoft 365 quarantine under a transport rule that enforces the email security gateway's verdict. The gateway labeled the sender as blocked.

The quarantine details in Microsoft 365 made it look worse than that:

- **DMARC:** Fail
- **DKIM:** Fail
- **SPF:** Permanent error
- **Composite authentication:** Pass
- **Threats:** None

A DMARC failure on an external sender looks like spoofing. The question was whether the authentication results were real or a side effect of the mail flow.

## Environment (generalized)

- Microsoft 365 tenant with a third-party API/inline email security gateway
- Mail flow: **Internet → Microsoft 365 → gateway → back to Microsoft 365 → mailbox**
- A transport rule quarantines messages based on headers the gateway stamps
- The sender's domain sends through Google Workspace

## Investigation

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

**6. Context checks**

- `In-Reply-To` and `References` pointed to message IDs from the recipient organization's own Exchange tenant, which means a real reply in an existing thread.
- The sender's timezone offset matched the vendor's region.
- No links or attachments were flagged as threats.

## Verdict & Reasoning

**False Positive.** The message was fully authenticated at the original hop. The DMARC failure was caused by the gateway modifying the message and relaying it from its own IPs, and Microsoft 365 corrected for that through ARC. The quarantine was a block-list policy decision, not a detection of malicious content.

## Accepted Risk

The block-list entry existed for a reason that wasn't fully documented (possibly a past user report). Releasing the message was accepted because authentication was clean at the source, the reply belonged to a verified ongoing thread, and no threats were found.

## Response / Disposition

- Removed the sender block-list entry in the email gateway
- Released the message from quarantine to the recipient
- Recommended telling the vendor that their SPF record has an invalid mechanism. It's hidden today only because their primary sending service matches before the error.
- Noted for the environment: a third-party gateway in the mail path makes raw SPF, DKIM, and DMARC results in Microsoft 365 unreliable. Read `compauth` and the ARC chain before calling something spoofed.

## Lessons Learned

- **Don't stop at "DMARC fail."** With a gateway that changes messages, the last hop's authentication results describe the gateway, not the sender.
- **Read headers bottom-up and follow the ARC instances.** Each `i=` shows what authentication looked like at that point in the path.
- **Learn the `compauth` reason codes.** `reason=130` means ARC overrode a DMARC failure; `1xx` means explicit authentication passed.
- **SPF stops at the first match.** A broken record can pass for one sending IP and permerror for another.
- **Separate who made the decision from who enforced it.** Microsoft quarantined the message, but the verdict came from the gateway's policy.
- **ARC vs. Enhanced Filtering:** Enhanced Filtering for Connectors only restores the original sending IP for SPF. ARC also covers DKIM breakage caused by message modification, which is why it was the mechanism that mattered here.
