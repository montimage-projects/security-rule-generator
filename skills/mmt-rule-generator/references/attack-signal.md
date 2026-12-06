# Attack and signal explanation

Every rule this skill produces, or fixes, ships with an explanation of **how the attack works** and **which network signal the rule uses to detect it**, with sources and the attack's **MITRE ATT&CK technique and CVE ids** whenever they can be found, plus its **CAPEC attack-pattern ids** when one fits. Write it while designing, before the rule exists: if you cannot say what the signal is and why it is distinctive, you are not ready to write the rule.

## When

1. **Design step:** write `$WORK/attack-signal.md` with the seven parts below (the ATT&CK, CAPEC and CVE ids come from the research step's lookup, see *Finding the references*). It is the design's explanation, shown with the design for approval. Check it: `$S/check_attack_signal.py --explanation "$WORK/attack-signal.md"`.
2. **Write step:** put the short version, with its `References:` line, in the rule file's header comment (format below).
3. **Report step:** copy the seven parts into the report section `## How the attack works and how the rule detects it`, updated with what the tests showed. Then run the full check (below). A run whose check does not print `RESULT PASS` is not COMPLETE.

## The seven parts

Each part is a bold label at the start of a paragraph or list, followed by text. Write plain sentences, not keywords.

| Label | What to write |
|---|---|
| `**Attack.**` | How the attack works, step by step: who sends what to whom, and what it achieves. 2–4 sentences. |
| `**Signal.**` | What the rule sees on the wire: protocol and layer, direction (client to server or reverse), the field, bytes or packet property, the value or pattern, and count or time window if any. Say **why it is distinctive**: why normal traffic does not look like this. |
| `**Rule logic.**` | How the rule turns the signal into an alert: events, order, back-references and window (mmt-security); header, flow, buffer, content, threshold, flowbits (Snort, Suricata). |
| `**Look-alikes.**` | Benign traffic that resembles the signal, and whether the rule tells it apart (and how), or not. |
| `**Evasions.**` | Known ways an attacker avoids the signal (encodings, splitting, slowing down, another field or protocol), and which of them the rule misses. |
| `**Sources.**` | A list with at least two lines: `- Attack: <URL> — <what it explains>` and `- Detection: <URL> — <what it says about detecting it>`. The attack source is required: an advisory, CVE or ATT&CK record, RFC or write-up always exists for an attack worth a rule. When no detection source exists, write `- Detection: none found — searched: <where you looked>`. |
| `**References.**` | The attack's threat-intelligence ids, as two required list lines, ATT&CK and CVE, and an optional CAPEC line between them. `- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery`: one or more technique or sub-technique ids (`T1234`, `T1234.001`), each with its attack.mitre.org URL and name, separated by `;`. `- CVE: CVE-2021-44228 https://www.cve.org/CVERecord?id=CVE-2021-44228 — <what it is>`: one or more CVE ids (`CVE-YYYY-NNNN`), each with its cve.org or nvd.nist.gov URL. When none is found, write `- ATT&CK: none found — searched: <where you looked>` or `- CVE: none found — searched: <where you looked>`; a generic flood, scan or password guessing exploits no vulnerability, so `CVE: none found` is the normal answer there. Optional: `- CAPEC: CAPEC-49 https://capec.mitre.org/data/definitions/49.html — Password Brute Forcing`: one or more CAPEC attack-pattern ids (`CAPEC-123`), each with its capec.mitre.org URL and name, or `- CAPEC: none found — searched: <where you looked>`. CAPEC covers network floods and scans poorly, so `CAPEC: none found` is a common, valid answer; leave the line out only when the run did not look. |

**Sources must be real.** Cite only pages you fetched in this run (`fetch_intel.py`, `fetch_url`, `curl`) or that the input supplied: an advisory, CVE or ATT&CK record, vendor or researcher write-up, RFC, or a public rule or detection guide. Never write a URL from memory. For the detection source, "none found — searched: …" is an acceptable answer; an invented link never is.

## Finding the references

The ATT&CK and CVE lookup is a required part of the research step, for every input, not only an id input; the CAPEC lookup is optional and never blocks the run. Look in this order and stop adding ids once each found id is confirmed:

1. **The input:** a CVE or ATT&CK id the user gave; the original rule's `reference:cve,<id>`, `reference:url,attack.mitre.org/techniques/…` or `metadata: mitre_technique_id <T>` (converters and reviews).
2. **Sources already fetched in this run:** the advisory, CVE record or write-up that explains the attack often names the CVE and the technique.
3. **The repository's data:** `landing-page/data/attack-references.json` lists the technique and CVE record URLs of the attacks already covered.
4. **A lookup:** the ATT&CK technique for the behaviour (`fetch_intel.py <T-id>` to confirm a candidate, or `fetch_url` / a web search on attack.mitre.org), and the CVE on cve.org or NVD (`fetch_intel.py <CVE-id>`).
5. **CAPEC candidates (optional):** `fetch_intel.py <T-id> --capec` lists the CAPEC attack patterns MITRE maps to the technique, and `fetch_intel.py <CVE-id> --capec` lists those linked to the CWE ids of the CVE's record (CVE → CWE → CAPEC). Both read the CAPEC STIX bundle; pass `--bundle <path>` to reuse a downloaded copy. A listed pattern is a candidate, never an answer: keep it only when its page (`fetch_intel.py CAPEC-<n>`) describes this attack, and otherwise write `none found — searched: …`. A wrong pattern misleads analysts more than a missing one.

Confirm every id by a page fetched in this run or supplied by the input or the repository: **never an id from memory**. Record what you found, or `none found — searched: <where>`, in `$WORK/research.md`. An invented id is worse than none: a technique or CVE that does not match the attack sends analysts the wrong way.

Snort 3 and Suricata 7 rules should also carry the ids as engine options, so tools that read rule metadata see them: `reference:cve,2021-44228;`, `reference:url,attack.mitre.org/techniques/T1110/001/;` and, for a CAPEC id, `reference:url,capec.mitre.org/data/definitions/49.html;` (Suricata may add `metadata: mitre_technique_id T1110.001;`). The check does not read these options; the `# References:` comment line is what it requires.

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

**References.**
- ATT&CK: T… https://attack.mitre.org/techniques/… — …   (or: none found — searched: …)
- CAPEC: CAPEC-… https://capec.mitre.org/data/definitions/….html — …   (optional; or: none found — searched: …)
- CVE: CVE-… https://www.cve.org/CVERecord?id=CVE-… — …   (or: none found — searched: …)
```

A report that covers several rules gives each attack its own `### ` subsection inside that section, and the subsection heading names the rule id of every rule it covers (for example `### Rules 233 and 1000001 — TCP SYN flood`). Rules of different engines that detect the same attack share one subsection.

## In the rule file

A short version, 4–7 lines, in the header comment. It travels with the rule when the rule is copied out of the report.

mmt-security (XML comment right after `<beginning>`; never put `--` inside a comment):

```xml
<beginning>
<!-- Attack: <one sentence>.
     Signal: <protocol, direction, field/value, window>; distinctive because <reason>.
     Sources: <attack URL>; <detection URL, or "detection: none found">
     References: ATT&CK <technique ids, comma-separated, or none found>; CAPEC <capec ids, comma-separated, or none found>; CVE <cve ids, comma-separated, or none found>
     Strength: <signature|heuristic|threshold|presence-only|policy>[; class <dns-heuristic|tls-heuristic|file-download-policy>]
     Constants: <constant> <source URL>#L<line>; <constant> lab-only — <why it holds outside the lab> -->
```

Snort and Suricata (`#` lines before the rule):

```text
# Attack: <one sentence>.
# Signal: <protocol, direction, field/value, threshold>; distinctive because <reason>.
# Sources: <attack URL>; <detection URL or "detection: none found">
# References: ATT&CK <technique ids, comma-separated, or none found>; CAPEC <capec ids, comma-separated, or none found>; CVE <cve ids, comma-separated, or none found>
# Strength: <signature|heuristic|threshold|presence-only|policy>[; class <dns-heuristic|tls-heuristic|file-download-policy>]
# Constants: <constant> <source URL>#L<line>; <constant> lab-only — <why it holds outside the lab>
```

Filled in, for example: `References: ATT&CK T1498.001, T1499.001; CAPEC none found; CVE none found`, `References: ATT&CK T1110.001; CAPEC CAPEC-49; CVE none found` or `References: ATT&CK T1190; CVE CVE-2021-44228`. The CAPEC part is optional: drop it, with its `;`, when the run did not look. Each part opens with its keyword (`ATT&CK`, `CAPEC`, `CVE`) and parts are separated by `;`, so separate the places in a `searched:` list with commas. `References` is capitalised; a lowercase `reference:` line copied from an original rule does not count.

The generator skills add two lines (montimage-projects/security-rule-generator#131, #132); the converters and reviews may add them:

- `Strength:` says how much the match alone proves: `signature` (a constant of the attack or tool, from its source), `heuristic` (a shape benign traffic can also have), `threshold` (a count or rate in a window), `presence-only` (the use of a legitimate service) or `policy` (real activity whenever it fires). `; class <tag>` names the rule classes whose look-alike scenarios it must face (`dns-heuristic`, `tls-heuristic`, `file-download-policy`; the generators' `references/lab-traffic.md` → *Look-alike scenarios*). For example `Strength: heuristic; class dns-heuristic`.
- `Constants:` gives, for each constant the rule matches, the source it comes from: a URL with its line (`#L42` or `line 42`; `section 4.1` for a specification), or `lab-only — <reason>` for a value seen only in a lab trace. Entries are separated by `;`. For example `Constants: "/beacon" https://raw.githubusercontent.com/mitre/sandcat/1a688193ede137bb62d99084823fefd06d7f3e7d/gocat/contact/api.go line 20; |05 00 00| https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm#tagcjh_17_06_01 section 12.6.1`.

## The check

```bash
$S/check_attack_signal.py --report "$WORK/report.md" --rule <rule file> [--rule <rule file> ...]
```

It prints a `PASS` or `FAIL` line per item and then `RESULT PASS` (exit 0) or `RESULT FAIL` (exit 2); exit 1 is a usage error. It checks that:
- the report has the section, and the section, or a subsection naming the rule's id, holds all seven labels with text;
- `**Sources.**` has an `Attack:` line with an http(s) URL and a `Detection:` line with a URL or `none found — searched: …`;
- `**References.**` has an `ATT&CK:` line and a `CVE:` line, each with well-formed ids (`T1234` or `T1234.001`; `CVE-YYYY-NNNN`) and the attack.mitre.org or cve.org/nvd.nist.gov URL, or `none found — searched: …`; a malformed id such as `T104` or `CVE-21-1` fails; a `CAPEC:` line, when present, is checked the same way (`CAPEC-123`, a capec.mitre.org/data/definitions/ URL), and `CAPEC-049` fails;
- each rule file's comments hold `Attack:`, `Signal:` and `Sources:` with text, the `Sources:` line gives at least the attack URL, and an XML rule still parses;
- each rule file's comments hold a `References:` line with an `ATT&CK` part and a `CVE` part, and optionally a `CAPEC` part, each giving well-formed ids or `none found`, and every id it names, CAPEC ids included, appears in the report's `**References.**` for that rule;
- nothing still holds a template placeholder such as `<one sentence>`, `<URL fetched in this run>` or `<technique ids, comma-separated, or none found>`;
- a `Strength:` line, when present, gives one of the five values and only known class tags; with `--require-strength` (the generators' Step 8) every rule needs one, and the report needs a `## Rules by strength` row per rule whose strength matches, with a look-alike estimate for a heuristic, threshold or presence-only rule. A look-alike scenario of the rule's class missing from that row, or still alerting for a heuristic or threshold rule, prints `PARTIAL` and `RESULT PARTIAL` (exit 3);
- a `Signal:` line that names constants (quoted strings, `|hex|` bytes, code spans, `0x` numbers) with no `Constants:` line, or a `Constants:` entry with no URL, no line or no reason for `lab-only`, prints `WARN`. A WARN never changes the result.

The rule id is the leading number of the rule file name (`230.ftp_password_guessing.xml` → 230).
