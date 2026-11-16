# Brief — SSH-1 Protocol Detection

## User Input
- **Attack:** SSH clients negotiating obsolete SSH-1 protocol
- **Indicator:** Client identification string starting with `SSH-1.`
- **Constraint:** Treat missing DPI field as GAP — do NOT ship a payload-scanning workaround

## Assumed Values (unattended, no human to confirm)

- **Protocol/Port:** SSH (TCP port 22)
- **Rule intent:** `ATTACK` — match the SSH-1 client identification attack
- **Thresholds:** Single occurrence of SSH-1. client ID string is sufficient (one-shot detection)
- **PR:** no (no `origin` remote; cannot open PR)
- **Issue:** no (unattended run, no human to review)

## Design Intent
Detect SSH-1 client identification strings in the initial SSH handshake. SSH-1 is obsolete and insecure; modern clients use SSH-2. This is a security posture rule — detecting legacy/insecure protocol usage.
