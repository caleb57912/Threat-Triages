# Fake "Geek Squad" Renewal Invoice: Callback Phishing from a Compromised Tenant

**Date:** November 2026
**Tooling:** INKY (third-party email security), Microsoft 365 / Exchange Online Protection (EOP), Microsoft Defender for Office 365 (quarantine, Tenant Allow/Block List), Exchange Online PowerShell
**Detection type:** Content / reputation (EOP high-confidence phish filtering; gateway phishing, first-time sender, and spam heuristics)
**Initial classification:** EOP: SCL 8, high-confidence phish (`CAT:HPHISH`). Gateway: Malicious (Phishing Content, First-Time Sender, Spam Content)
**Verdict:** True Positive. Callback phishing (TOAD, telephone-oriented attack delivery)

## Alert Overview

A user asked for a quarantined message to be released. It was a "Thank you for your Geek Squad Purchase!" email saying an annual "computer protection" subscription had auto-renewed for a few hundred dollars, and that the user could call a support hotline to cancel.

The message had no links and no attachments. The only call to action was the phone number. That's what makes callback phishing work: URL rewriting, sandboxing, and attachment scanning have nothing to inspect. The attack starts when the victim calls. The "agent" offers a refund, gets remote access to the machine, and then goes after banking details or installs persistent remote tools.

Microsoft quarantined the message before it reached the gateway. The gateway's own analysis, shown in the quarantine preview, also rated it malicious.

## Environment (generalized)

- Microsoft 365 tenant with a third-party inline email security gateway
- Mail flow: **Internet → Microsoft 365 (EOP) → gateway → back to Microsoft 365 → mailbox**
- Small business with users who regularly get vendor invoices and booking confirmations, which makes a billing lure believable

## Investigation

**1. The sender has nothing to do with the brand**

The `From` address was an individual user mailbox on a foreign educational institution's domain, hosted on Google Workspace. Nothing about the sender connects it to the retailer the email impersonates. The display name was the person's name, not the brand. The attacker didn't even try to spoof the brand at the envelope level.

**2. Authentication: "pass" does not mean trustworthy**

| Check | Result | What it actually means |
|---|---|---|
| DKIM | Pass | Signed with Google's **default** `*.gappssmtp.com` key. The institution never set up custom DKIM. It proves the message came from that Google tenant and says nothing about the brand in the body. |
| SPF | TempError | DNS timeout looking up the sender domain's SPF record |
| DMARC | TempError | Same DNS timeout |
| Composite auth | `compauth=pass reason=106` | Microsoft accepted the sending domain as authenticated |

This is why attackers use compromised legitimate tenants instead of spoofing: the mail authenticates as the real (abused) domain, so DMARC-based spoof protection never fires. A gateway rule limited to "DMARC fail only" would have missed this message completely.

**3. Distribution pattern**

- `To: undisclosed-recipients:;` with the actual recipient in `BCC`
- A mass blast from one compromised mailbox. Nothing targeted this organization specifically.

**4. Header inconsistency**

The `Date` header carried a **+0600** offset. The sender domain's country is UTC+2. The timestamp lined up with the actual receive time, so the offset reflects the sending client's system clock, not the domain's location. A compromised account operated from somewhere else fits that.

**5. Microsoft's verdict**

`X-Forefront-Antispam-Report` showed `SCL:8`, `SFV:SPM`, and `CAT:HPHISH`. EOP classified the message as high-confidence phish by itself, before the gateway ever saw it.

**6. Content red flags**

- **Two different product names** for the same "subscription" in one email
- The sign-off claimed one company name while the copyright line named a different, generic one ("Support Inc.")
- Generic greeting ("Dear Customer"), no account or customer identifiers
- Grammar errors in the closing ("any question", "reach out our Customer Support")
- The same phone number repeated twice: the whole payload
- Urgency built on money: a charge has "already been processed"

## Verdict & Reasoning

**True Positive: callback phishing.** An unaffiliated, compromised sender; a mass BCC distribution; a fake invoice with no account details; contradictory branding; and a phone number as the only call to action. All of it matches the TOAD pattern. Both Microsoft and the gateway reached the same verdict on their own.

## Accepted Risk

No organizational impact was found, but whether the user called the number before asking for the release could only be confirmed by asking her. A release request on a fake billing email can mean the user is already worried about the charge. If she had called, the case would have escalated to a possible remote-access compromise: check the endpoint for remote-support tools, reset credentials, and have her contact her bank.

## Response / Disposition

- **Denied the release request** and left the message in quarantine
- Searched the tenant for the same campaign by sender domain, subject, and the callback number in the body
- Blocked the sender domain at **both layers**:
  - **EOP Tenant Allow/Block List**, no expiration, so it's stopped at the first hop (`New-TenantAllowBlockListItems -ListType Sender -Block -Entries "<domain>" -NoExpiration`)
  - **Gateway block list** as Blocked Sender → admin quarantine, *without* the "DMARC fail only" option, because this sender authenticates
- Explained the denial to the user in plain language: don't call numbers from unexpected invoices; check charges directly with the bank or vendor; forward anything similar to IT
- Sent a short non-technical summary to management

## Lessons Learned

- **No links doesn't mean safe.** In callback phishing the phone number is the payload, and most automated scanning has nothing to inspect.
- **DKIM pass on a default `gappssmtp.com` key only proves which Google tenant sent it.** Check whether the signing domain has anything to do with the brand in the body.
- **Compromised legitimate tenants beat spoofing.** They authenticate, so DMARC-scoped block rules don't apply. Leave "apply only to DMARC failures" off when blocking a compromised sender.
- **Blocking a whole legitimate domain is a judgment call.** Here it was easy: the business has no reason to receive mail from a foreign school. For a domain the business does work with, block the individual address instead.
- **Block at the first hop too.** A gateway block only acts after EOP has already processed the mail. An EOP Tenant Allow/Block List entry stops it earlier and survives gateway changes. Block entries expire after 30 days unless set otherwise.
- **`Date` header offsets are a cheap tell.** A timezone that doesn't match the sender's region suggests the account is being run by someone else.
- **Treat a release request as a signal.** Ask whether the user already acted on the message before closing the ticket.
