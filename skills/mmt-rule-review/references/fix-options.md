# Fix options (read at Step 4)

One complaint, one fix — but list every candidate in `candidates.txt` first, with the class it belongs to and the count it should change on the reproduction traces. Pick the one whose measured change matches the complaint. The `--fix-class` the recall guard takes names this family.

## By root-cause class

### logic / missing state → `--fix-class logic`

- **Count sessions, not events.** Replace per-message conditions with the session-level shape (e.g. N connections *closed* inside the window, not N packets seen). Precision up; recall usually kept because the attack creates the same sessions.
- **Constrain the direction.** Add `initiator`/direction conditions the attack always has (`client` opens to the server). Cheapest false-positive fix when `evidence.initiator` says the alerting side is the wrong one.
- **Fix the state machine.** Add the missing reset or attribute check rather than a second counter — two counters on loosely related events desynchronise under retransmissions.

Trade-off: the more precisely the fix describes the attack, the more a variant that differs slightly evades it. Declare each known variant as `--evasion-attack` + `--known-evasion`.

### threshold → `--fix-class threshold`

- **Raise the count or shorten the window.** Works only with a `--boundary-attack` trace between the old and new limits; without one the verdict is THRESHOLD_UNBOUNDED and the status PARTIAL at best.
- **Split a conflated counter.** If one counter mixes the attack events with benign ones, count only the attack-shaped events (`logic` class) instead of raising the limit — raising it alone trades precision for evasion room an attacker can drive under.

### attribute → `--fix-class attribute`

- **Use a different exported attribute.** When the needed field is missing, the fix is a proxy on attributes MMT-DPI does export — e.g. for ssh, session size/timing where authentication is invisible. A proxy always trades either recall (attacker mimics the benign proxy shape) or precision (other protocols share it); say which and on which trace it was measured.
- **Write the MMT-DPI maintainers' request** when no exported attribute approximates the missing one (mmt-rule-generator does the same). The run is at most PARTIAL.

### state → `--fix-class state`

- **Gate on an earlier observable state.** For `state_not_observable` root causes, count the transitions that precede the invisible one (key exchange finished, session closed early). This is the rule-1 pattern: "three SSH sessions that end before the server has sent much" as a proxy for failed logins. Measure it on the true benign shape too — a git fetch that ends quickly must stay silent in the fix, or the proxy moved the false positive rather than removing it.

### tuning → `--fix-class tuning`

- Cosmetic or deployment-local fixes (severity, description, port list). Use only when the semantics are already right; a tuning fix that changes detection behaviour is mis-classed.

## Cross-cutting rules

- **A fix that weakens recall is never COMPLETE.** Any attack trace with fewer alerts after the fix needs an explicit `--expect-attack <n> --reason` — and a count below the original's only ever yields PARTIAL (ALERTS_REDUCED). A reduction with no reason is RECALL_LOSS.
- **Evasion is declared, not discovered later.** Every variant the fix cannot catch is a `--known-evasion` line; a trace demonstrating one is `--evasion-attack`.
- **Working as intended** has no fix option: WONT_FIX with the measured evidence is the deliverable. Never loosen a correct rule to silence a correct alert.
- **Performance fixes do not exist yet** in this skill — a `performance` or `crash` report type stops at Step 1.
