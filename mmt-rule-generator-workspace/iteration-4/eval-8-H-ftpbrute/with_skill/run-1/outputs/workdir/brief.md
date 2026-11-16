# MMT Rule Generator Brief

## Attack Description
FTP brute force: many failed logins (530 replies) from the same client to an FTP server within a short time.

## Parameters
- **Variant/Stage**: Authentication brute force — repeated failed login attempts (USER/PASS with 530 responses)
- **Protocol/Port**: FTP, TCP port 21
- **Rule intent**: ATTACK (match the attack pattern)
- **Thresholds**: ASSUMED: 5+ failed authentication attempts (530 responses) within 30 seconds from the same source IP
- **PR**: no (unattended run)
- **Issue**: no (unattended run)

## Unanswered Points (ASSUMED)
- Threshold: 5 failed logins in 30s window
- Rule type: ATTACK
- Evidence: Lab-generated (no existing pcap found)
- Benign: Normal FTP usage (successful login or no login)
