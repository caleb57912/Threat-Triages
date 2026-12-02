# Email Analysis Runbook

Runbook for deciding whether a reported or quarantined email is malicious. Once you have a verdict, act on it with the [Email Response Runbook](email-response-runbook.md). Every step uses INKY, built-in M365 portals, or free web tools; PowerShell only where there is no portal option. **[MDO]** = optional shortcut that needs Defender for Office 365.

**Portals:** Defender `security.microsoft.com` · Exchange admin center (EAC) `admin.exchange.microsoft.com` · Entra `entra.microsoft.com` · M365 admin `admin.microsoft.com`

---

## 0. Release gate (do this before any release)

A release can't be undone from INKY quarantine, and INKY doesn't re-apply delivery rules on release.

Not in INKY? Microsoft quarantined it before INKY saw it → use Defender → Email & collaboration → Review → **Quarantine** for the same steps.

1. INKY → quarantine → open the message → view the message headers → copy all.
2. Open [Message Header Analyzer](https://mha.azurewebsites.net) (free Microsoft tool) → paste → **Analyze headers**.
3. Check:

| Check | Where in MHA | Don't release if |
|---|---|---|
| Verdict | Forefront Antispam Report → Protection Policy Category, Spam Confidence Level | `HPHISH`/`PHSH`/`SPOOF`/`MALW`, SCL 5–9 |
| Auth | Other headers → Authentication-Results | SPF fail/softfail + DKIM none/fail + DMARC fail, `compauth=fail` |
| Origin | Received headers → Hop 1; Forefront → PTR Record | Bare IP or VPS/hosting PTR (e.g. colocrossing), not the sender's mail provider |
| Forwarding | Other headers → `ARC-Seal` | Not present (nothing explains the auth failures) |

4. All four red → **don't release**, go to the [Email Response Runbook](email-response-runbook.md). Mixed → steps 1–5.
5. Unsure → call or Teams the user or sender (using contact info you already have): "Did you send this?"

**MHA troubleshooting**

| Symptom | Cause | Fix |
|---|---|---|
| Only 1 hop, almost no fields | Blank line between every header line; parsing stops at the first one | Paste into Notepad++ → Edit → Line Operations → **Remove Empty Lines** → copy again. Or download the original message from INKY, open the .eml in Notepad, and copy everything above the first blank line. |
| `X-Microsoft-Antispam-Mailbox-Delivery missing` | Normal for quarantined mail (never delivered) | Ignore |
| `Sender failed DMARC validation` / `Message was marked as spam` | MHA restating the auth and spam results | Treat as red flags, confirm in the table above |
| Spam rules / ARA numbers | Internal Microsoft rule IDs | Ignore |

---

## 1. Collect

- [ ] **Who else got it:** INKY → search the message analysis by sender address (then sender domain and subject) over the last 30 days.
  - Note every hit: recipient, INKY verdict, and whether it was delivered or quarantined. Delivered copies need purging if malicious.
  - Open INKY's analysis on each hit; repeat lures from the same sender or domain mean a campaign.

## 2. Sender

- [ ] **Envelope vs. display sender:** MHA → Other headers → `Return-Path` vs. the From line at the top.
  - Different domains → red flag (unless a known mail service like a newsletter platform).
- [ ] **Brand vs. signer:** MHA → Authentication-Results → `header.d=` (the domain that DKIM-signed it).
  - Claims to be DocuSign/Microsoft/PayPal but `header.d=` isn't their domain (or `none`) → not from that brand.
- [ ] **Sender IP:** MHA → Forefront Antispam Report → copy **Connecting IP Address** → paste into [AbuseIPDB](https://www.abuseipdb.com) → **Check**.
  - Usage Type "Data Center/Web Hosting/Transit" or prior abuse reports → red flag.
  - MHA's **PTR Record** is the hostname that owns the IP (reverse DNS). `...host.colocrossing.com` = rented VPS, not a mail provider.
- [ ] **Domain age:** [lookup.icann.org](https://lookup.icann.org) → enter the sender domain → **Lookup** → read **Created**.
  - Under 30 days old → red flag.
- [ ] **Lookalike domain:** compare it letter by letter with the real one: swapped characters (`rn` for `m`, `0` for `o`), extra words (`microsoft-support.com`), wrong ending (`.co` vs `.com`).
- [ ] **Punycode:** domain starts with `xn--` → it contains foreign letters that look identical to English ones (Cyrillic `а` vs Latin `a`). Treat as a lookalike.
- [ ] **Reply-To:** MHA → Other headers → `Reply-To`. Present and different from From → replies go to the attacker.

## 3. Links

- [ ] **Check INKY's link verdict first.** Flagged → treat as malicious.
- [ ] **Get the real URL without clicking:** INKY → message analysis → links list, or the message preview → hover or right-click → **Copy link address**. Never left-click.
- [ ] **Unwrap rewritten links** (INKY or Safe Links): the real address is after `url=` in the copied link. Paste the whole link into [CyberChef](https://gchq.github.io/CyberChef) → type `URL Decode` in Operations → drag it into Recipe → read Output.
- [ ] **Scan it:** [urlscan.io](https://urlscan.io) → paste the URL → set visibility to **Private** (so client links aren't published) → Scan.
  - Check the **screenshot** and the **final URL**. A sign-in page on a domain the brand doesn't own → phish.
  - Optional second opinion: [VirusTotal](https://www.virustotal.com) → URL tab.

## 4. Attachments

- [ ] Check INKY's attachment verdict. Flagged → treat as malicious. Never open it to check.
- [ ] No verdict or unclear → escalate; don't open it.

## 5. Content

- [ ] **Encoded strings** ("security codes", reference IDs, long random text in links):
  - Looks like base64 if it's letters/numbers/`+`/`/`, often ending in `=` or `==`.
  - [CyberChef](https://gchq.github.io/CyberChef) → paste into Input → type `From Base64` in Operations → drag into Recipe → read Output.
  - Output is the recipient's email address → phishing kit pre-filling a fake login page. Malicious.
- [ ] **QR codes:** never scan with a phone. Snipping Tool → capture the QR → save as PNG → CyberChef → Input → **Open file** (folder icon) → add `Parse QR Code` to Recipe → Output is the URL → run it through step 3.
- [ ] **Phone number to call** ("call to cancel", "billing questions"): search the number in quotes on Google and compare it with the number on the brand's official website. No match → callback phish.
- [ ] **Payment or bank detail change:** call the vendor at a number from your own records or their official site, never one in the email.
- [ ] **Notification** (file shared, signature needed, password reset, sign-in alert): open the real service by typing its address yourself (e.g. `docusign.com`, `portal.office.com`) and check whether the item exists. Doesn't exist → phish.

---

## 6. Verdict

- [ ] **Malicious:** phish, spoof, callback scam, malware, or fraud → [Email Response Runbook](email-response-runbook.md), *Malicious*.
- [ ] **Benign:** auth and origin match the real sender, links and content check out → [Email Response Runbook](email-response-runbook.md), *Benign*.
- [ ] Write down the evidence (the four gate checks plus anything from steps 1–5).

---

## Traps

- **From = To doesn't mean a self-send.** Outside origin + failed auth = spoof.
- **Auth pass ≠ safe.** It proves the domain, not that the domain or account is trustworthy.
- **DMARC fail ≠ phish** when ARC shows a forwarding hop.
- **A clean URL scan ≠ safe.** Phish pages hide from scanners.
- **No links ≠ safe.** Callback scams use a phone number.
- **Never release to see where the links go.**
