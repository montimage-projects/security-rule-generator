# Questions for /mmt-rule-generator: SSH-1 Protocol Detection

## User Request
"Detect SSH clients that negotiate the obsolete SSH-1 protocol (client identification string starting with 'SSH-1.'). Treat a missing DPI field as a gap: do not ship a payload-scanning workaround."

## Questions

1. **Variant/stage to detect**: The user specified SSH-1 client identification string ("SSH-1."). This is clear.
   → ASSUMED: Detect SSH-1 client identification strings at the very first packet of the connection.

2. **Target protocol/service and port**: SSH, port 22 (standard).
   → ASSUMED: tcp port 22 (SSH).

3. **Rule intent**: ATTACK — match the attack (SSH-1 protocol negotiation attempt).
   → ASSUMED: ATTACK.

4. **Thresholds**: Not specified. For a single-packet detection (SSH-1 identification string), no threshold is needed.
   → ASSUMED: No threshold needed; single packet match.

5. **Authorizations**:
   - Open a PR when all checks pass? → ASSUMED: Yes.
   - File an mmt-dpi issue if a DPI gap is found? → ASSUMED: Yes.

## Repo Sync Note
- **SKIPPED**: No `origin` remote configured. Logged this in the report.
