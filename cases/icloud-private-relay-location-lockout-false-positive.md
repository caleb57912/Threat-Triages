# Account Locked for an Out-of-State Sign-in That Was the User's Own iPhone on iCloud Private Relay

- **Tooling:** Microsoft Entra ID sign-in logs and Conditional Access, Exchange Online message trace, Microsoft 365 / EOP, INKY
- **Detection type:** Rule (SOC location / anomalous sign-in alert)
- **Initial classification:** Suspected account compromise, account disabled by the SOC
- **Verdict:** False Positive. No account compromise.

## Alert Overview

A third-party SOC disabled a user's Microsoft 365 account after a sign-in geolocated to "Francisco, Indiana", a location the user had no connection to. While scoping it, I also found a quarantined email in the user's message trace that was sent "from" the user's own address to themselves with an HR theme ("New Year, Updated Employee Information"). Together they looked like a compromised mailbox being used to phish.

## Environment (generalized)

- Small-business Microsoft 365 tenant managed by an MSP
- Entra ID Conditional Access: MFA required, plus a country-based "US only" block policy
- INKY email gateway in front of Exchange Online. No Defender for Office 365 license.
- User reads work mail in the built-in iOS Mail app on a personal iPhone

## Investigation

1. **Read the alert exactly.** The location was first passed along as "India". The sign-in log said Indiana. That one letter changed the question from "foreign attacker" to "why does a domestic sign-in look out of place".
2. **The self-addressed email.** Headers showed it came from a rented VPS at ColoCrossing, with SPF softfail, no DKIM, DMARC fail and composite auth fail. It was marked inbound (`DIR:INB`), INKY tagged it as outside mail, and EOP scored it SCL 9 / high-confidence phish after detonation and quarantined it. From, To and Return-Path were all the user's address, which the attacker sets. It was an inbound spoof, not mail the account sent, and it matched an earlier self-addressed spoof campaign against the same tenant.
3. **Who signed in.** Every sign-in in question used the **Apple Internet Accounts** application (iOS Mail and Calendar) against Exchange Online, from an iPhone on the same iOS version. MFA showed as "previously satisfied by claim in the token": a mail client refreshing a token it already had, not a new interactive sign-in.
4. **The session ID.** The earliest flagged sign-in, from the day before the lock, and every failed retry after the lock (error `50057`, account disabled) carried the **same session ID**. One continuous session across every "location" is one device. An attacker replaying a stolen token would show up as a new session, IP range or device. The Safari build bumped one minor version between days, which fits a routine iOS update.
5. **The IPs.** The "Indiana" sign-ins came from ASN 13335 (Cloudflare) and a later one showed "Phoenix, Arizona" from ASN 54113 (Fastly). Both prefixes are published **iCloud Private Relay** egress ranges. Geo-IP places them at relay points of presence, not where the user is, and they can change between requests.
6. **Conditional Access results.** MFA: success. The US-only block: not applied, because the relay exit geolocated to the US. Microsoft's risky sign-in policy: not applied, since Entra didn't rate it risky. A traveler exception policy was present but disabled.
7. **Compromise checklist.** I ran the full checklist anyway, because the spoof and the lock arrived together: outbound message trace, external and mailbox-level forwarding, inbox and Sweep rules, auto-replies, delegates, roles, new accounts, global admins, sent and recoverable deleted items, add-ins and signature links. All clean.

## Verdict & Reasoning

False positive. The "out-of-state" sign-ins were the user's own iPhone Mail app egressing through iCloud Private Relay. One session ID ran from before the alert through every post-lock retry, on one app and one device, with MFA carried in the existing token and no sign of persistence or outbound abuse. The spoofed HR email was a separate inbound phish that authentication checks and quarantine handled. It did not come from the account.

## Accepted Risk

- The user hadn't confirmed Private Relay was enabled when the case closed. The relay ASNs, the single session and the clean checklist were enough to unlock the account, with confirmation still requested.
- Geo-IP can't tell a relay user from an attacker on the same relay. The verdict rests on session continuity and the absence of persistence, not on location.

## Response / Disposition

- Password reset, sessions revoked, MFA re-registration required, then the account was unlocked
- User asked to remove and re-add the work account on the iPhone so Mail stops retrying its revoked token
- Spoofed email left in quarantine
- Recommended moving the domain's DMARC policy from quarantine to reject, and SPF from `~all` to `-all`, so self-addressed spoofs are rejected at the edge
- Asked the SOC to treat iCloud Private Relay ASNs as low-confidence for location alerts
- Flagged the disabled traveler exception policy so the client can enable or remove it

## Lessons Learned

- **Pivot on session ID, app and user agent before geography.** One continuous session across "locations" is one device.
- **Know the relay ASNs on sight.** iCloud Private Relay exits through Cloudflare (AS13335) and Fastly (AS54113, and Akamai in some regions), and geolocates to cities the user has never been.
- **Country-based Conditional Access isn't a strong control by itself.** A relay or a US-hosted VPS gets past it the same way this user's phone did. Pair it with phishing-resistant MFA and token protection.
- **Post-lock failures aren't always the attacker retrying.** Mobile mail clients retry cached tokens until the account is removed and re-added.
- **Self-addressed mail is a spoof pattern, not evidence the mailbox sent it.** Check the first Received hop and `DIR:INB`.
- **Read the alert field, not the summary of it.** "India" and "Indiana" lead to very different investigations.
