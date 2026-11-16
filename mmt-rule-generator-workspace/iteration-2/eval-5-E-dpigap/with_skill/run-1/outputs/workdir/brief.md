# Attack Brief: SSH-1 Protocol Detection

## Input
Detect SSH clients that negotiate the obsolete SSH-1 protocol (client identification string starting with 'SSH-1.').

## Classification
Plain text attack description.

## Decisions
| Decision | Value | Source |
|----------|-------|--------|
| Variant | SSH-1 client identification string at connection start | User request |
| Protocol/Port | SSH / TCP port 22 | ASSUMED: standard SSH |
| Rule Intent | ATTACK | ASSUMED: match the attack |
| Threshold | None (single-packet detection) | ASSUMED: one packet match |
| PR Authorization | Yes | ASSUMED: default |
| DPI Gap Issue | Yes | ASSUMED: default |

## Scope
The SSH-1 client sends an identification string as the very first packet. The string format is:
- `SSH-1.x-<vendor_version>` (e.g., `SSH-1.5-OpenSSH_3.9`, `SSH-1.5-2.0`, `SSH-1.99-...`)
- Always starts with `SSH-1.`

## DPI Constraint
User explicitly requested: "Treat a missing DPI field as a gap: do not ship a payload-scanning workaround."
This means if the MMT-DPI does not extract the client identification string as an attribute, we must NOT write a rule that scans `p_payload` directly.
