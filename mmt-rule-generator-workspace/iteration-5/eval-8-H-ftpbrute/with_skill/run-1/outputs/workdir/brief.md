# MMT Rule Generator Brief

## Attack Description
FTP brute force: many failed logins (530 replies) from the same client to an FTP server within a short time.

## Decisions

| Decision | Value | Source |
|----------|-------|--------|
| Rule intent | ATTACK | User description |
| Protocol | FTP (TCP port 21) | User description |
| Variant | Repeated failed authentication (530 response) | User description |
| Thresholds | ASSUMED: ≥5 failed logins (530) within 60 seconds from same source IP | Unattended — skill proposes |
| Evidence pcap | Lab-generated (no repo pcap for FTP brute force found) | Skill will generate |
| Benign pcap | Normal FTP login (single success or failure) | Skill will generate |
| PR | no | No human available to approve |
| Issue | no | No human available to file |
