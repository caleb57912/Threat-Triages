# Email Analysis Checklist

A step-by-step checklist for deciding whether a reported or quarantined email is legitimate, spam, or malicious. Work through the steps in order. Each step lists what to check, what a good result looks like, and the traps that lead to wrong conclusions.

---

## 1. Get the full picture first

- [ ] Get the raw headers or the email gateway's message detail view, not just a screenshot of the body.
- [ ] Note who received it, how many people received it, and whether it reached the inbox or was quarantined.
- [ ] Check whether other users or clients got the same or a similar message. Search the gateway by sender, subject, and URL.
- [ ] Ask whether anyone clicked a link, opened an attachment, replied, or called a phone number in the message. Confirm with click logs (Safe Links, gateway URL rewriting, proxy/DNS logs) instead of relying only on what the user says.
- [ ] Save the original message (.eml/.msg) as evidence before anything is purged or released.
- [ ] Note the gateway's own verdict and score (SCL, spam/phish category) and why it was delivered or quarantined.

> **Trap:** Judging from the body alone. Phishing copies legitimate templates exactly. Verdicts come from headers, links, and context, not how the email looks.

---

## 2. Sender and authentication

- [ ] **Envelope sender (Mail From / Return-Path):** which domain actually sent it?
- [ ] **Header From:** what the user sees. Does it match the envelope domain, or is it a display-name trick ("Microsoft" &lt;random@gmail.com&gt;)?
- [ ] **SPF:** pass or fail, and for which domain?
- [ ] **DKIM:** pass or fail, and which domain signed it (`d=`)?
- [ ] **DMARC:** pass or fail? DMARC passing means the visible From domain aligns with SPF or DKIM.
- [ ] **Sending infrastructure:** HELO hostname, sender IP, and reverse DNS. Do they belong to the claimed sender (for example, Microsoft's EOP range for Microsoft notifications)?
- [ ] **Domain age and reputation:** a newly registered domain, a lookalike (`rnicrosoft`, `micros0ft-support`), a punycode/homoglyph domain (`xn--`), or a free-mail sender claiming to be a company is a red flag.
- [ ] **Received chain:** read the `Received:` hops from bottom to top. Does the path make sense for the claimed sender, and was the message sent at a plausible time?
- [ ] **Known contact:** is this a real vendor or contact the user deals with? If so, could their account be compromised (reply-chain hijacking, a "new" thread from a real address)?

> **Trap:** "SPF/DKIM/DMARC pass, so it's safe." Authentication proves the email came from the domain it claims. It says nothing about whether that domain or account is trustworthy. Attackers send from their own authenticated domains, from compromised accounts, and from legitimate services (SharePoint, DocuSign, PayPal invoices) that pass every check.
>
> **Trap:** "DMARC failed, so it's phishing." Forwarding, mailing lists, and ARC handling break authentication on legitimate mail all the time. Check the ARC results and the forwarding path before calling it malicious.

---

## 3. Message structure

- [ ] **Message-ID:** does its format match what the claimed service normally generates?
- [ ] **Internal consistency:** do IDs, tenant IDs, account names, and recipients match across the headers, body, and links?
- [ ] **Recipient:** does it make sense that this person got it? Is it a shared mailbox, alias, or distribution list?
- [ ] **Reply-To:** is it different from the From address? Replies going to an outside or free-mail address are a red flag.

---

## 4. Links

- [ ] List every URL: the actual destination, not the anchor text.
- [ ] Check each domain: is it owned by the claimed sender, or is it a lookalike, URL shortener, open redirector, or free hosting site?
- [ ] Watch for legitimate services used as a hop (SharePoint/OneDrive shares, Google Docs, Canva, Dropbox, form builders) that lead to a credential page.
- [ ] If needed, detonate in a sandbox or URL scanner. **Do not open links on your own workstation.**
- [ ] Does any link lead to a sign-in page? Which domain is it really on?
- [ ] Watch for adversary-in-the-middle (AiTM) kits that proxy a real sign-in page and steal the session token. MFA does not stop these.

> **Trap:** "The URL scanner says it's clean." Many phishing pages show harmless content to scanners and only serve the phishing page to real visitors, specific regions, or after a CAPTCHA. A clean scan of a suspicious link is not a clean verdict.

> **Trap:** "The link is on microsoft.com / sharepoint.com, so it's safe." Attackers host phishing on legitimate platforms. Look at who owns the tenant or file and where the link goes next.

---

## 5. Attachments

- [ ] Note the file name, type, and size. Watch for double extensions (`invoice.pdf.exe`), HTML/SVG attachments, password-protected archives, ISO/IMG, and OneNote files.
- [ ] Hash the file and check its reputation.
- [ ] Detonate in a sandbox if it's unknown. Do not open it on a production machine.
- [ ] Does a PDF or document contain only a link or QR code? If so, treat it as a link and analyze where it goes.
- [ ] HTML attachments: check for HTML smuggling (embedded base64 or JavaScript that builds a file or page locally) and for pages that pre-fill the recipient's email address.

---

## 6. Content and social engineering

- [ ] Urgency, threats, or deadlines ("account will be closed", "payment overdue")?
- [ ] Requests for credentials, payment, gift cards, banking changes, or a phone call?
- [ ] Callback numbers (fake Geek Squad / PayPal / Norton invoices)? Look up the number.
- [ ] Does the request match how this sender normally communicates?
- [ ] QR codes? Decode them and analyze the URL like any other link.
- [ ] Payment or banking change requests (BEC): verify by calling a known number from your own records, never a number in the email.
- [ ] Hidden text, zero-width characters, or images of text used to get past filters?

---

## 7. Context: does the event behind the email make sense?

- [ ] If it's a notification (password reset, file shared, mass deletion, sign-in alert), did that event actually happen? Check the service's own portal or audit log rather than trusting the email.
- [ ] Did several users or clients get it at once? If so, look for a shared cause: a campaign, a vendor change, a tool or policy push.

> **Trap:** "The email is legitimate, so we're done." A real notification can still report a real problem: mass file deletion (ransomware, sync error, insider), a new sign-in, a mailbox rule change. Confirm the underlying event.

---

## 8. Verdict

- [ ] **Benign / legitimate:** authentication and infrastructure match the claimed sender, links go where they should, and the event checks out.
- [ ] **Spam:** unwanted but not harmful.
- [ ] **Phishing / malicious:** impersonation, a credential harvest, malware, a callback scam, or fraud.
- [ ] Write down the evidence for the verdict and any trap you ruled out.

---

## 9. Response

**If malicious:**
- [ ] Purge the message from all mailboxes and block the sender, domain, and URLs.
- [ ] For anyone who clicked or entered credentials: reset the password, revoke sessions, check MFA methods, inbox rules, forwarding, and recent sign-ins.
- [ ] For anyone who ran an attachment: isolate the endpoint and run an EDR investigation.
- [ ] Tell affected users what happened and what to watch for.

**If benign:**
- [ ] Release it if it was quarantined, and allow-list it only if it's needed and narrowly scoped.
- [ ] Tell the user it's safe and whether they need to do anything.

**Either way:**
- [ ] Submit the message to the vendor (for example, Microsoft as phish or not-junk) so filtering improves.
- [ ] Record the verdict, evidence, actions, and status in the ticket. Defang IOCs when sharing them (`hxxps://example[.]com`).
- [ ] Note anything that should change: a gateway rule, an allow/block list entry, or user training.
