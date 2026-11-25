# Root-cause classes (read at Step 3)

Class the complaint before choosing a fix — the class decides which `references/fix-options.md` patterns apply and which `--fix-class` the recall guard takes. Classes are not exclusive in principle but a run picks the dominant one and says why; a fix addressing only a secondary class is still PARTIAL on the primary reproduction.

## Classes

| Class | The complaint is really | How to test it |
|---|---|---|
| **logic / missing state** | The rule fires on the right fields but the wrong pattern: it counts events instead of sessions, matches any direction, or never resets its state. | Diff the original's `boolean_expression` against the reproduction trace's session shape: count the real events mmt-security generated (the alert's attributes), not the packets you assume were sent. |
| **state_not_observable** | The condition the rule needs (login failed? session authenticated?) is inside an encrypted or invisible channel — the network cannot see it at all. | Show that the deciding event never reaches the engine: replay the trace and list the protocol attributes mmt-security exports for those frames. If the attribute is absent from the trace AND from MMT-DPI, no exact fix exists — only a proxy or WONT_FIX. |
| **threshold** | The rule's count or time limit no longer matches the attack: legitimate bursts cross it (false positive) or the attack stays under it (false negative). | Replay a burst ladder: same traffic shape, varying count and window. The class is only proven with a `--boundary-attack` trace sitting between the old and the new limit — without it the guard yields THRESHOLD_UNBOUNDED. |
| **DPI attribute gap** | A field the fix needs exists in the protocol but MMT-DPI does not export it. | Probe with `$MRG`'s attribute tools against the installed `MMT_DPI_DIR`; a gap is a written request to the MMT-DPI maintainers plus at best a PARTIAL fix on the visible fields. |
| **direction / initiator** | The rule watches both directions but the attack only ever runs one way — so legitimate reverse traffic (a server's own scans, backup checks) trips it. | Compare `report.evidence.initiator` with the reproduction: if the alerting connections are opened by the side the attack never uses, the fix is an initiator/direction condition. |
| **working as intended** | The rule does exactly what it was written to do — the deployment is unusual, the traffic genuinely is anomalous, or the reporter wants it to do something else. | Show the reproduction alerts exactly per the written semantics and that every more precise version loses real attacks. The outcome is WONT_FIX with the evidence, not a loosened rule. |

## Evidence ladder reminders

- Reproduce first, class second. A class chosen from the XML alone usually names the mechanism the reporter guessed at, not the one the trace shows.
- `evidence.initiator`, `direction`, `top_sources` and `alert_counts` in the report are class hints — e.g. one monitoring host as the top source argues for direction/initiator — but the reproduction trace decides.
- When the reproduction needs traffic the lab cannot produce (encrypted state inside the channel — `state_not_observable` — is the usual case), capture the closest observable shape and say exactly which rung of the ladder failed.
