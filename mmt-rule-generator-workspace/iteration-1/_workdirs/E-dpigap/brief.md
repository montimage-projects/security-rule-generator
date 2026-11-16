# Attack Brief: SSH-1 Protocol Detection

## Input
Detect SSH clients that negotiate the obsolete SSH-1 protocol (client identification string starting with 'SSH-1.').

## Classification
Plain text description.

## Decisions

### Variant/Stage to Detect
**Answer:** Client identification phase — the very first packet from the SSH client containing its version string.

### Target Protocol/Service and Port
**Answer:** SSH (TCP port 22). The SSH-1 client identification string is sent in the first packet of the SSH handshake.

### Rule Intent
**Answer:** ATTACK — match the attack behavior (obsolete protocol negotiation).

### Thresholds
**Answer:** Single-packet signature. One occurrence is sufficient — the SSH-1 identification string is present in the first client packet.

### Authorizations
**Answer:** 
- Open a PR when all checks pass? **NO** (user explicitly said "do NOT open a PR")
- File an mmt-dpi issue if a DPI gap is found? **YES** (user said "Treat a missing DPI field as a gap")

## Assumptions
- The SSH-1 client identification string is the first data sent by the SSH client after the TCP handshake.
- The string format is "SSH-1.x-..." where x is the sub-version (e.g., "SSH-1.5-OpenSSH_3.6.1p2").
- We are looking for the literal prefix "SSH-1." in the initial SSH message.
