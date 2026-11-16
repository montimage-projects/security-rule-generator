# Questions and Answers (Unattended Run)

## Q1: Which variant/stage to detect?
**A**: Detect rapid successive SSH connections (handshakes) from same source to same destination — the connection pattern that precedes password guessing.

## Q2: Target protocol/service and port?
**A**: SSH, TCP port 22.

## Q3: Rule intent?
**A**: ATTACK — match the attack behavior.

## Q4: Thresholds (rate, count, time window)?
**A**: ASSUMED: 4+ SSH connections from same src to same dst within 10 seconds. This is a reasonable threshold for brute force detection.

## Q5: Authorizations?
**A**: ASSUMED: PR filing authorized (default: yes). DPI gap issue filing authorized (default: yes).
