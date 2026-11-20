# Existing rules and external traces

Read the search part in Step 2 and the rest in Step 6. The point: the report shows how the new rule compares with any rule that already covers the attack, and how it behaves on traffic this run did not make. A rule tested only on its own traces proves less than one that also holds up on someone else's capture.

Contents: [Search](#1-search-step-2) · [Re-check after generation](#2-re-check-after-the-rule-is-written-step-6) · [Comparison runs](#3-comparison-runs-step-6) · [Report](#4-what-the-report-shows-step-8)

## 1. Search (Step 2)

Record both lists in `$WORK/research.md`, under `## Existing rules` and `## External traces`. Write every match, not only the first. When nothing matches, write the line `None found — searched: <where> for <terms>`; an empty section is not allowed.

### Existing rules

| Where | Command |
|---|---|
| This rules repo | `grep -il -e '<CVE-id>' -e '<keyword>' "$R/rules/"*.rules` |
| Rulesets the user has (ET Open, ET Pro, Suricata Traffic ID) | `grep -i -e '<CVE-id>' -e '<keyword>' <path>/*.rules` |
| Public rulesets | ET Open for Suricata (https://rules.emergingthreats.net/open/, the directory closest to the version `suricata.sh info` prints). Download the rule text with `curl -sL` into `$WORK/rulesets/` and grep it. Never run a ruleset updater (suricata-update). Snort community rules are prior art only: they cannot run here |

Each row in research.md has:

- the sid and rev;
- the source: a path, or the URL plus the ruleset version or date;
- whether it ships disabled: a leading `#`, as many ET rules do;
- what it detects;
- the match basis: `reference:cve`, the same buffer and content, or keyword only.

A rule covers the same attack when it checks the same indicator: the same buffer with the same content or pcre. A shared protocol or keyword is not enough. List those rules as `related, not compared`.

**Cite, never copy.** Third-party rules carry their own licences (BSD for ET Open, GPL v2 for Snort community rules), and their sids are outside the local range. Never paste their text into `$R`, the new rule or the report. Name sid, rev and URL, and describe the differences.

### External traces

An external trace is any pcap this run did not generate:

- traces of other rules in this repo (`$R/tests/*/`, `$R/labs/*/out/`), labelled with their own provenance;
- public pcaps (`references/research-and-evidence.md`);
- a pcap the user supplied.

For each one record:

- path or URL;
- SHA-256;
- role (`attack`, holding which variant; or `benign`, same protocol);
- size.

`test_rule.sh` accepts only cyberlab traces for `--attack`/`--benign`, so external traces go in as `--extra`. Their alert counts are reported as additional evidence and never count toward COMPLETE. The cyberlab mission still runs for every variant (`references/lab-traffic.md`).

## 2. Re-check after the rule is written (Step 6)

Before the comparison runs, search again with what the new rule actually contains. The Step 2 search knew only the attack; the rule now names exact buffers and patterns.

```bash
grep -il -F -e '<content string 1>' -e '<content string 2>' "$R/rules/"*.rules "$WORK/rulesets/"*.rules 2>/dev/null | grep -v '<Name>.rules'
```

Use each `content` string and `pcre` literal, the `reference:` values, and the `msg` keywords. Add new matches to research.md with match basis `re-check: same buffer and content`. If the re-check finds nothing new, say so in the report.

## 3. Comparison runs (Step 6)

**New rule on external traces.** Add `--extra <external trace>` once per external trace to the Step 6 `test_rule.sh` command. Each one prints `NOTE extra <trace>: N alert(s) for sid <sid>`. Judge it against the trace's role.

- **Attack trace of a variant in the brief's scope, 0 alerts:** fix it (Step 6 item 2, a counted iteration) or explain it under Limits, for example: another variant, inside TLS, a truncated capture.
- **Benign trace, any alerts:** same rule, fix or explain.

Never drop either from the report.

**Existing rule on the same traces.** Put the existing rule in a work copy: `$WORK/existing/<sid>.rules`, never `$R/rules/`, and never committed. Add the rules that set the `flowbits` it checks, from the same ruleset. Drop a leading `#` if the rule ships disabled. A rule from `$R/rules/` runs from its own path. Then run it on the same traces:

```bash
$S/test_rule.sh --rule "$WORK/existing/<sid>.rules" --sid <sid> \
  --attack <each cyberlab attack trace> --benign <each cyberlab benign trace> --extra <each external trace> \
  [--var NAME=VALUE]... --evidence "$WORK/evidence/existing-<sid>"
```

How to read this run:

- It is comparison data. Its exit 2 is not a Step 6 failure and does not count toward the 5 iterations.
- `NOTE rule sid … below 1000000` is expected for a third-party rule. So is `FAIL rule helper sid … below 1000000` when the work copy carries its flowbits setters (`noalert` helpers from the same ruleset).
- Pass each variable the rule uses with `--var`, for example `--var HTTP_PORTS=80` or `--var HTTP_SERVERS=any`. A lint failure that remains means the rule is `not runnable here: <first lint error>`, for example a keyword this Suricata version lacks or a missing dataset file. The comparison is then static only.
- Never edit the existing rule to make it pass.
- When several rules match, run the closest one: the one sharing the most indicators. List the others.

## 4. What the report shows (Step 8)

`references/final-report.md` has two sections for this: *Results per trace* and *Comparison with existing rules*. They hold:

- every trace with its kind: `generated` (cyberlab lab capture or crafted) or `external` (repo path, or public URL plus SHA-256);
- each trace's role, the expected result, the alert count of the new rule and of each compared existing rule (`—` where that rule did not run);
- for each compared rule:
  - sid, rev and source, and how it was found (Step 2 or the re-check);
  - the buffers, content, anchors, flow and threshold each rule uses, and the variants each covers;
  - where the counts differ, and why;
  - a verdict: `new rule adds coverage`, `equivalent`, `existing rule is better on <trace>`, or `not comparable: <reason>`;
- `None found — searched: …` lines when there was no existing rule or no external trace.

When an existing rule already detects everything the new rule does, the Decision says so: the user may prefer to enable that rule instead. These sections never change the status rules.
