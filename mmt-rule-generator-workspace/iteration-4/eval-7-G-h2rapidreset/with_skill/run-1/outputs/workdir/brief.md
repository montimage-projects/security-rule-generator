# Brief — CVE-2023-44487 (HTTP/2 Rapid Reset)

## Attack
HTTP/2 Rapid Reset — a client opens many HTTP/2 streams with HEADERS frames and immediately cancels each with RST_STREAM, exhausting server stream resources.

## Variant / Stage to detect
HEADERS frame followed by RST_STREAM on the same stream_id within a very short window (< 100 ms), indicating a rapid-reset pair.

## Protocol / Port
HTTP/2, typically port 443 (TLS) or 80 (clear-text). The rule will match HTTP/2 frames regardless of port since DPI classifies by protocol.

## Rule intent
ATTACK — match the attack pattern.

## Thresholds
ASSUMED: detect individual HEADERS→RST_STREAM pairs (single-pair detection). Rate-based detection (many pairs in a window) is noted as a future enhancement but not implemented in this rule.

## PR
no (unattended run)

## Issue
no (unattended run)

## Unanswered points
- Rate threshold for flood detection: ASSUMED — not implemented (single-pair detection only)
- TLS-encrypted traffic: ASSUMED — this rule only detects clear-text HTTP/2 (TLS would be a DPI GAP)
