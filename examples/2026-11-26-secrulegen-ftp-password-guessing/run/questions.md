## Question

Intake for T1110.001 FTP password guessing. Proposed defaults: variant = online brute-force of FTP USER/PASS on TCP/21 (plaintext, client->server login attempts answered by 530); rule intent = ATTACK; threshold = let skill propose (>=5 failed logins, i.e. 530 replies, from one client to one server within 60 s -- final values chosen at design from the lab trace); PR: no; Issue: no (unattended). Rule id 230. Confirm?

Answer used: Confirmed: ATTACK, FTP TCP/21, >=5 x 530 replies same client/server within 60 s (propose after lab), PR: no, Issue: no.

## Question

Design. Attack: an attacker tries many passwords on the FTP control channel (TCP/21, cleartext); every wrong PASS draws a "530 Not logged in." reply from the server. Rule 230 (ATTACK, THEN chain of 5 events, nested operators, window 60 s overall): event 1 = server reply with ftp.packet_response_code == 530 (ip.src != ip.dst); events 2-5 = another 530 with ip.src == ip.src.1 and ip.dst == ip.dst.1 (same server, same client; ports not keyed so per-attempt connections are covered). Alert on the 5th. Back-references on event 1, per-step window 0+..60 s. Rule fires once per overlapping 5-chain; false positives: legit users mistyping (<5 fail in 60 s), NAT'd shared clients, scanners/monitors. Attributes: ftp.packet_response_code, ip.src, ip.dst. Approve design with threshold 5/60 s (to confirm against lab trace)?

Answer used: Approved: 5 x 530 replies, same server+client, 60 s window, ATTACK.

