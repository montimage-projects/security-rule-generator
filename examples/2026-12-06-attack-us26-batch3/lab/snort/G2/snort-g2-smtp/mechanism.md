# Mechanism: smtp-delivery

## Who is who
- 198.51.100.10 (victim, hostname mail) — Postfix SMTP server for domain lab.test, mailboxes alice/bob/hr.
- 198.51.100.11 (generator) — swaks + python SMTP client (the attacker, and in benign mode an ordinary user).
- capture — tcpdump in the victim's network namespace, filter tcp port 25.

```mermaid
sequenceDiagram
    participant C as client 198.51.100.11
    participant S as Postfix 198.51.100.10
    C->>S: EHLO / MAIL FROM / RCPT TO / DATA
    S-->>C: 250 / 550 replies
```

All credentials and mailboxes are throwaway values inside the lab's internal network; no payload, macro or real credential is ever sent.

## internal-phish.pcap
T1534 Internal Spearphishing: one SMTP transaction from an internal sender to an internal mailbox, carrying a credential-harvest URL in the message body; the server accepts (250).

## phish-attachment.pcap
T1566.001 Spearphishing Attachment: one SMTP transaction with a MIME attachment whose filename is invoice-884213.docm and type application/vnd.ms-word.document.macroEnabled.12. The attachment is an inert stand-in (no VBA).

## email-enum.pcap
T1589.002 Gather Victim Identity Information (Email Addresses): the client probes candidate recipients with RCPT TO and reads the 250 (valid) vs 550 (unknown) oracle; no message body is ever sent.

## email-bomb.pcap
T1667 Email Bombing: 100 messages are delivered to one recipient in a short burst (a flood of MAIL FROM/DATA transactions).

## benign-mail.pcap
Benign: one ordinary internal message, single recipient, no link and no attachment.

## References
- T1534 Internal Spearphishing — https://attack.mitre.org/techniques/T1534/
- T1566.001 Spearphishing Attachment — https://attack.mitre.org/techniques/T1566/001/
- T1589.002 Email Addresses — https://attack.mitre.org/techniques/T1589/002/
- T1667 Email Bombing — https://attack.mitre.org/techniques/T1667/
- swaks — https://github.com/jetmore/swaks
