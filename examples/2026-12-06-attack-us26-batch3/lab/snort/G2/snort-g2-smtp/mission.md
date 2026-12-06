# Mission: smtp-delivery

> snort-G2 writer copy of the batch-3 G2 lab (compose project cyberlab-attack-us26-b3-snort-g2-*, TEST-NET-3 subnet); the extra modes are listed under Traces.

Goal: traces of email-delivery attacks and benign mail over SMTP, for batch-3 ATT&CK email-delivery detection rules (security-rule-generator #91).
Scope: SMTP (TCP 25) between an internal Postfix victim (mail.lab.test) and a swaks/python client; one lab, several attack modes plus a benign mode.
Consumer: detection-rule skills (Snort 3, Suricata 7, mmt-security).
Standards: ATT&CK T1534 (Internal Spearphishing), T1566.001 (Phishing: Spearphishing Attachment), T1589.002 (Gather Victim Identity Information: Email Addresses), T1667 (Email Bombing).
Method: a real Postfix SMTP server; swaks sends real SMTP transactions; a python client performs RCPT-TO recipient enumeration against the server's valid/unknown oracle. All content is inert (no macros, no payloads, no real credentials). Departure from the dataset tools: MailEnabler/Thunderbird (T1534) and theHarvester/bulk-email-verifier (T1589.002) are reimplemented with swaks/python that produce the same SMTP wire behaviour; swaks is the real T1667 tool.
Tool version: swaks (Debian 12 package), Postfix 3.7 (Debian 12-slim). Era: 2024-01..2026-05.
Generator: lab — a real SMTP server and a real/reimplemented SMTP client; reason: timing, framing and the 250/550 oracle must come from a real server.
Server/client: victim builds ./victim-image (Postfix); generator builds ./client-image (swaks + python3).
Traces:
- internal-phish.pcap — T1534: swaks sends an internal spear-phishing email (mallory@lab.test -> alice@lab.test) with a credential-harvest link in the body; the server accepts it (250).
- phish-attachment.pcap — T1566.001: swaks sends an email carrying an inert macro-enabled-document attachment (invoice-884213.docm, application/vnd.ms-word.document.macroEnabled.12); the server accepts it.
- email-enum.pcap — T1589.002: a python client enumerates 10 candidate mailboxes with MAIL FROM + RCPT TO; valid recipients answer 250, unknown ones 550, and no DATA is ever sent.
- email-bomb.pcap — T1667: swaks floods the server with 100 messages addressed to one recipient.
- benign-mail.pcap — benign: one ordinary internal email (alice@lab.test -> bob@lab.test), no link, no attachment.

- benign-hard.pcap — snort-G2 hard negative: 6 ordinary mails (one with a hostname login link, an IP-literal non-login link, .docx + .pdf attachments; five reminders in a row) and one mistyped recipient rejected once (550 5.1.1).
- email-enum-long.pcap — snort-G2 extra: the same RCPT prober with 30 candidates in sessions of 10 (Postfix drops a session after 20 errors); 25 x 550, no DATA.

## Log
- 2026-12-06: snort-G2 writer copy, extra modes added for hard negatives / threshold evidence.
- 2026-12-06: created for issue #91 batch 3 group G2 (email + web delivery labs).
