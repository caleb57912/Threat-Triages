# Credential Attack After a Suspicious "Quarantine" Sign-in Page, Stopped by Smart Lockout

- **Tooling:** Microsoft Entra ID (sign-in logs, audit logs), Microsoft 365
- **Detection type:** User report
- **Initial classification:** Suspected account compromise (user report)
- **Verdict:** True Positive (attempted account takeover, no compromise)

## Alert Overview

A user reported that signing in to Microsoft 365 through Safari on her iPhone led to a flashing page with "Quarantine" on it, and that it had happened once before. Worried she had been hacked, she changed her password within the hour. Afterwards, mail on her iPhone stopped syncing, and her sign-in log filled with failed logins from several countries.

## Environment (generalized)

Cloud-only Microsoft 365 tenant with a third-party email gateway. User on a personal Mac and iPhone with Microsoft Authenticator. No Conditional Access policy applied to the sign-ins in question.

## Investigation

1. **Timeline anchor.** The audit log showed the user's self-service password change, and in the same second an `Update StsRefreshTokenValidFrom` event. That event means every refresh token and session issued before the reset was invalidated.
2. **Interactive sign-ins.** The user's own sessions (Mac Safari, home ISP, My Sign-ins and OneDrive) matched her account of events. About two hours after the reset, the first outside attempt failed with **50126** (invalid password). It came from a satellite ISP, used the `Azure Active Directory PowerShell` client, and sent a bare `Mozilla/5.0` user agent, which is scripted tooling rather than a person. Over the next day and a half, a steady stream of attempts from residential IPs in several countries (Azure AD PowerShell and Azure CLI) all failed with **50053**: Smart Lockout and IP reputation blocking.
3. **Older audit history.** Going back a month turned up self-service password reset attempts in the early-morning hours, weeks before the report. They were blocked because SSPR wasn't enabled for the user. The attempts used a two-year-old Windows Edge user agent from an IP that wasn't the user's, and the user is on a Mac. The account had been targeted well before the "Quarantine" page.
4. **MFA method change.** An `Update user` event from the Azure MFA StrongAuthenticationService a few days earlier looked like a possible attacker-added method. Diffing the `StrongAuthenticationPhoneAppDetail` before/after values by method ID showed the same four methods on both sides. The only change was a new APNs push token for the Authenticator registration already on the user's iPhone, which iOS issues after an update or reinstall.
5. **Security info registration.** The night of the report, the user opened the passkey setup screen but never completed it. No method was registered by anyone in the past month.
6. **Non-interactive sign-ins.** Every success came from the user's own IP. No replayed token appeared from anywhere else.

## Verdict & Reasoning

The attack was real: the username had been probed for weeks, and an automated campaign tried the account right after the incident. It failed for two reasons. The user reset her password before the first attempt (the first try returned "invalid password"), and Smart Lockout blocked everything after that. Nothing succeeded from outside, no MFA method or device was added, and no stolen token was used.

**Traps avoided:**
- *"Sign-ins from many countries means she's compromised."* Every one of them failed. A lockout working as designed looks alarming in the log.
- *"The Quarantine page is where this started."* The audit log showed targeting weeks earlier.
- *"An MFA service 'Update user' event means an attacker added a method."* Diff the method IDs first. A push-token refresh looks identical in the list view.
- *"Mail on her phone fails, so the attacker locked her out."* iOS Mail still had the old password saved.
- *"Conditional Access: Not Applied means CA was bypassed."* The attempts failed at the credential and lockout stage before any CA policy was evaluated.
- *"The sign-in URL she saved in her notes is a leaked credential."* It was a genuine Microsoft redirect carrying a single-use authorization code that had long expired.

## Accepted Risk

The "Quarantine" page could not be identified because the user cleared her browser history before it was collected. That risk was accepted: whatever the page captured was invalid before the first attack attempt, sessions were invalidated at the reset and revoked again during the investigation, and no outside access succeeded.

## Response / Disposition

- Revoked all sessions for the account.
- Had the user re-enter her new password in iPhone Mail.
- Recommended an alert on repeated lockout (50053) events for a single account, and a Conditional Access baseline for the tenant.

## Lessons Learned

- Read the audit log a month back, not just the night of the report. Early reset probes show whether a user was already on a target list.
- Before calling an MFA change suspicious, diff the method details by ID.
- Ask for the lure URL (a history screenshot) before the user starts cleaning up.
- A fast self-service password reset by the user, plus Smart Lockout, can beat an automated campaign on its own. The detection gap was that the user noticed before any alert did.
