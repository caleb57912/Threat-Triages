# "3 Day Blinds" Offer: One Newly Registered Domain, Six Rotating Lures

**Date:** November 2026
**Tooling:** INKY (third-party email security), Microsoft 365 / Exchange Online Protection (EOP), RDAP / WHOIS
**Detection type:** Content / reputation (EOP high-confidence phish; gateway Phishing Content and Newly Registered Domain)
**Initial classification:** EOP: SCL 9, high-confidence phish (`CAT:HPHISH`). Gateway: Phishing Content, Newly Registered Domain
**Verdict:** True Positive: affiliate lead-generation spam campaign with brand impersonation, sent from a throwaway domain

## Alert Overview

A user asked for a quarantined "3 Day Blinds" promotion to be released: a BOGO 50%-off fall upgrade offer. Microsoft quarantined it before the gateway saw it. The gateway's analysis flagged phishing content and a newly registered domain.

Pivoting on the **sender domain** in the gateway turned up five more messages to the same user over about two weeks, all flagged and none delivered. Each one used a different lure.

## Environment (generalized)

- Microsoft 365 tenant with a third-party inline email security gateway
- Mail flow: **Internet → Microsoft 365 (EOP) → gateway → back to Microsoft 365 → mailbox**
- The recipient's business has nothing to do with home goods, legal services, or insurance

## Investigation

**1. The campaign, by sender domain**

| Order | Lure | Category |
|---|---|---|
| 1 | "3 Day Blinds" BOGO 50% off fall upgrade | Brand impersonation |
| 2 | Free case review for an infant formula / NEC lawsuit | Mass-tort lead generation |
| 3 | "Budget Blinds" free window consultation | Brand impersonation (a **direct competitor** of #1) |
| 4 | "Make your vision benefits count" | Insurance / benefits lead generation |
| 5 | "See what switching could mean for you" | Generic plan switching |
| 6 | Black Friday "up to 38% off your plan" | Seasonal plan discount |

All six came from the same address, with matching From and Reply-To, sent through Amazon SES and a marketing ESP. Both of the user's addresses (her primary and a short alias) were on the list. That points to a purchased or brokered list, not a signup.

**2. Strongest single indicator**
The same sender claimed to be both 3 Day Blinds and Budget Blinds, which compete directly. No legitimate sender represents both. Add lawsuit, vision benefits, and plan-switching offers and the pattern is clear: an affiliate network rotating lures over one throwaway domain.

**3. Domain age**
RDAP showed the domain was registered about **10 days before the first message**, through a budget registrar, with Cloudflare nameservers and the registrant redacted. The gateway's domain-age figure on the second message matched. Its figure on the first message didn't, because that message never reached the gateway (EOP quarantined it first), which also explains why the gateway flagged the second message as a "First-Time Sender."

**4. Authentication passed**
SPF, DKIM (signed by both the sending domain and Amazon SES), and DMARC all passed, with `compauth=pass reason=100`. That only proves the throwaway domain authorized its own SES account. It says nothing about the brand in the display name.

**5. Reputation**
- EOP on the first message: `SCL:9`, `SFV:SPM`, `CAT:HPHISH`
- Gateway: suspicious WHOIS combination, newly registered domain, Microsoft spam verdict
- No public footprint for the domain. The same BOGO blinds lure has been seen from rotating throwaway domains for years.

**6. Borrowed credibility**
The footer carried what looked like real license numbers and a physical address, copied from the brand to look legitimate.

## Verdict & Reasoning

**True Positive.** A newly registered domain impersonating two competing brands and rotating unrelated lead-generation lures, sent to a brokered list. Authentication passing doesn't change anything: the domain is authentic, the brand claims aren't.

## Accepted Risk

The links weren't followed live. They were inspected from the preview and raw HTML instead, because releasing a message to "see where it goes" puts it in the user's inbox.

## Response / Disposition

- **Declined the release request.** Told the user that if she wants the deal, she should go to the brand's own website directly.
- Left all six messages in quarantine
- Recommended blocking the sender domain in the EOP Tenant Allow/Block List and the gateway block list, plus a tenant-wide Threat Explorer / message trace for the domain
- Watch for the same lures from new domains, since operations like this rotate domains often

## Lessons Learned

- **Pivot on the sender domain, not the topic.** Triaging each message by its lure hides the campaign. The domain is the indicator.
- **DMARC pass validates the From domain, not the display name.** A throwaway domain can authenticate perfectly.
- **Competing brands from one sender is a giveaway.** Real brands don't share a mailing domain with their competitors.
- **Copied footers are camouflage.** License numbers and addresses are easy to lift and prove nothing.
- **Don't unsubscribe from spam operations.** It confirms the address is live. Block the domain instead.
- **Don't release to investigate.** Inspect hrefs from the preview or raw HTML. The gateway re-scans on release, but other delivery rules aren't reapplied.
- **Domain age is a strong, cheap signal.** RDAP takes seconds and a domain under a few weeks old sending brand offers is rarely legitimate.
