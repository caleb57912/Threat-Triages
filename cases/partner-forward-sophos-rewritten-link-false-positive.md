# "Misleading Link" on a Partner Forward Caused by the Partner's Own Link Rewriter

- **Tooling:** INKY, Microsoft 365, base64 decoding
- **Detection type:** Email gateway rules (First-Time Sender, Misleading Link)
- **Initial classification:** Caution, delivered with a warning banner
- **Verdict:** False Positive

## Alert Overview

The email gateway flagged a forwarded group-booking notice from a cruise line. A partner agency had received it in a shared mailbox and forwarded it on. The banner listed two reasons: **First-Time Sender** and a **Misleading Link** whose text said adobe.com but whose destination was sophos.com.

## Environment (generalized)

- Microsoft 365 tenant protected by a third-party email gateway (not Sophos)
- Sender: a partner organization on its own Microsoft 365 tenant, behind Sophos Email

## Investigation

1. **Authentication.** SPF, DKIM and DMARC all passed for the partner's domain. HELO and sending IP were Microsoft's outbound servers. Microsoft scored it as not spam.
2. **The flagged link.** It was a Sophos click-time protection wrapper. Its `u=` parameter base64-decoded to the cruise line's standard "download Adobe Reader" page, which matched the visible link text exactly.
3. **Whose rewriter?** This tenant doesn't use Sophos. The partner's Sophos Email rewrote the link when the original notice arrived there, and their forward carried the wrapped link along. The gateway saw adobe.com text on a sophos.com link and called it misleading.
4. **Everything else in the message.** No other links, just two 1x1 tracking pixels: a read receipt from the partner's shared-inbox app at the top (their forward wrapper), and an Amazon SES open pixel at the bottom (the cruise line's original). Both are well-known platform domains.
5. **Content.** A routine release of unsold group cabins, sent in the usual window before sailing. No request for credentials, payment, banking changes or a callback.

## Verdict & Reasoning

**False positive.** The only link goes where it says. The mismatch came from a security product on the sender's side, and first-time sender is normal between two agencies sharing a group booking.

## Accepted Risk

- Passing authentication doesn't rule out a compromised partner mailbox. Accepted because the content asks for nothing and the only link is a vendor download page.

## Response / Disposition

- Left the message delivered; no block.
- Let the user know it was safe.
- Optionally reported the false positive to the gateway vendor for sender-side rewritten links.

## Lessons Learned

- **Decode wrapped URLs before trusting a misleading-link flag.** Sophos, Safe Links and Proofpoint all hide the real destination in a parameter.
- **Know which link rewriters are yours.** A wrapper you don't run came from the sender's side.
- **"Authentication passed" proves who sent it, not that it's safe.** Content and requested actions carry the risk call.
- **Tracking pixels are context, not evidence.** They're a privacy concern, not a payload.
