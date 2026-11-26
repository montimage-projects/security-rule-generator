# Attack and signal explanation

Every rule this skill produces, or fixes, ships with an explanation of **how the attack works** and **which network signal the rule uses to detect it**, with sources. Write it while designing, before the rule exists: if you cannot say what the signal is and why it is distinctive, you are not ready to write the rule.

## When

1. **Design step:** write `$WORK/attack-signal.md` with the six parts below. It is the design's explanation, shown with the design for approval. Check it: `$S/check_attack_signal.py --explanation "$WORK/attack-signal.md"`.
2. **Write step:** put the short version in the rule file's header comment (format below).
3. **Report step:** copy the six parts into the report section `## How the attack works and how the rule detects it`, updated with what the tests showed. Then run the full check (below). A run whose check does not print `RESULT PASS` is not COMPLETE.

## The six parts

Each part is a bold label at the start of a paragraph or list, followed by text. Write plain sentences, not keywords.

| Label | What to write |
|---|---|
| `**Attack.**` | How the attack works, step by step: who sends what to whom, and what it achieves. 2–4 sentences. |
| `**Signal.**` | What the rule sees on the wire: protocol and layer, direction (client to server or reverse), the field, bytes or packet property, the value or pattern, and count or time window if any. Say **why it is distinctive**: why normal traffic does not look like this. |
| `**Rule logic.**` | How the rule turns the signal into an alert: events, order, back-references and window (mmt-security); header, flow, buffer, content, threshold, flowbits (Snort, Suricata). |
| `**Look-alikes.**` | Benign traffic that resembles the signal, and whether the rule tells it apart (and how), or not. |
| `**Evasions.**` | Known ways an attacker avoids the signal (encodings, splitting, slowing down, another field or protocol), and which of them the rule misses. |
| `**Sources.**` | A list with at least two lines: `- Attack: <URL> — <what it explains>` and `- Detection: <URL> — <what it says about detecting it>`. The attack source is required: an advisory, CVE or ATT&CK record, RFC or write-up always exists for an attack worth a rule. When no detection source exists, write `- Detection: none found — searched: <where you looked>`. |

**Sources must be real.** Cite only pages you fetched in this run (`fetch_intel.py`, `fetch_url`, `curl`) or that the input supplied: an advisory, CVE or ATT&CK record, vendor or researcher write-up, RFC, or a public rule or detection guide. Never write a URL from memory. For the detection source, "none found — searched: …" is an acceptable answer; an invented link never is.

## In the report

```markdown
## How the attack works and how the rule detects it

**Attack.** …

**Signal.** …

**Rule logic.** …

**Look-alikes.** …

**Evasions.** …

**Sources.**
- Attack: https://… — …
- Detection: https://… — …   (or: none found — searched: …)
```

A report that covers several rules gives each attack its own `### ` subsection inside that section, and the subsection heading names the rule id of every rule it covers (for example `### Rules 233 and 1000001 — TCP SYN flood`). Rules of different engines that detect the same attack share one subsection.

## In the rule file

A short version, 3–6 lines, in the header comment. It travels with the rule when the rule is copied out of the report.

mmt-security (XML comment right after `<beginning>`; never put `--` inside a comment):

```xml
<beginning>
<!-- Attack: <one sentence>.
     Signal: <protocol, direction, field/value, window>; distinctive because <reason>.
     Sources: <attack URL>; <detection URL, or "detection: none found"> -->
```

Snort and Suricata (`#` lines before the rule):

```text
# Attack: <one sentence>.
# Signal: <protocol, direction, field/value, threshold>; distinctive because <reason>.
# Sources: <attack URL>; <detection URL or "detection: none found">
```

## The check

```bash
$S/check_attack_signal.py --report "$WORK/report.md" --rule <rule file> [--rule <rule file> ...]
```

It prints a `PASS` or `FAIL` line per item and then `RESULT PASS` (exit 0) or `RESULT FAIL` (exit 2); exit 1 is a usage error. It checks that:
- the report has the section, and the section, or a subsection naming the rule's id, holds all six labels with text;
- `**Sources.**` has an `Attack:` line with an http(s) URL and a `Detection:` line with a URL or `none found — searched: …`;
- each rule file's comments hold `Attack:`, `Signal:` and `Sources:` with text, the `Sources:` line gives at least the attack URL, and an XML rule still parses;
- nothing still holds a template placeholder such as `<one sentence>` or `<URL fetched in this run>`.

The rule id is the leading number of the rule file name (`230.ftp_password_guessing.xml` → 230).
