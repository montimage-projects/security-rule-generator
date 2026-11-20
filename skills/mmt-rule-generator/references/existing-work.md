# Existing rules and external traces

Read the search part in Step 2 and the rest in Step 6. The point: the report shows how the new rule compares with any rule that already covers the attack, and how it behaves on traffic this run did not make. A rule tested only on its own traces proves less than one that also holds up on someone else's capture.

Contents: [Search](#1-search-step-2) · [Re-check after generation](#2-re-check-after-the-rule-is-written-step-6) · [Comparison runs](#3-comparison-runs-step-6) · [Report](#4-what-the-report-shows-step-8)

## 1. Search (Step 2)

Record both lists in `$WORK/research.md`, under `## Existing rules` and `## External traces`. Write every match, not only the first. When nothing matches, write the line `None found — searched: <where> for <terms>`; an empty section is not allowed.

### Existing rules

| Where | Command |
|---|---|
| mmt-security `rules/` | `grep -il -e '<CVE-id>' -e '<keyword>' rules/*.xml`; also each design attribute: `grep -l '<proto>.<att>' rules/*.xml` |
| Rules in other engines (ET Open, Snort community, a ruleset the user names) | `grep -i -e '<CVE-id>' -e '<keyword>' <path>/*.rules` on rule text the user has, or text read from the public index (https://rules.emergingthreats.net/open/). Read rule text only; never run a ruleset updater |

Each row in research.md has the rule (path and `property_id`, or sid and rev), its source, what it detects, and the match basis: CVE id, the same indicator, or keyword only. A rule covers the same attack when it checks the same indicator: the same field or buffer with the same value or pattern. A shared protocol or keyword is not enough. List those rules as `related, not compared`.

mmt-security rules can be compared by running them (part 3). Snort and Suricata rules cannot run here. Compare them on indicators only, and cite them by sid and URL. Never copy their text: they carry their own licences (GPL v2 for Snort community rules, BSD for ET Open).

### External traces

An external trace is any pcap this run did not generate: a pcap already in the repo (`check/pcap`, `test/pcap`) or a public one (sources in `references/research-and-evidence.md`). For each one record:

- path or URL;
- SHA-256;
- role (`attack`, holding which variant; or `benign`);
- size, and the trim applied, if any.

External traces are tested **in addition to** the generated ones: the cyberlab mission still runs for every variant (`references/lab-traffic.md`). Only when cyberlab is unavailable or BLOCKED does an external trace stand in as that variant's evidence in the main Step 6 run, as before; the status rules are unchanged.

## 2. Re-check after the rule is written (Step 6)

Before the comparison runs, search again with what the new rule actually contains. The Step 2 search knew only the attack; the rule now names exact attributes and values.

```bash
grep -l '<proto>.<att>' rules/*.xml | xargs grep -il '<value or pattern from the boolean_expression>' | grep -v '^rules/<id>\.'
```

Use each attribute and value the rule checks, plus the keywords in its `description`. Add new matches to research.md with match basis `re-check: same attribute and value`. If the re-check finds nothing new, say so in the report.

## 3. Comparison runs (Step 6)

Run them after the main Step 6 run ends `RESULT PASS`, or after the iteration cap. Write each output to `$WORK/compare/` with `| tee "$WORK/compare/<label>.txt"`.

**New rule on external traces.** Pass each external trace in its own role, together with the main run's traces:

```bash
$S/test_rule.sh --rule rules/<id>.<short_name>.xml --id <id> --attack <generated attack>... --benign <generated benign>... \
  --attack <external attack>... --benign <external benign>... | tee "$WORK/compare/new.txt"
```

**Existing rule on the same traces.** Use the same trace list, with `--rule` pointing at the existing rule in `rules/` and `--id` set to its `property_id`. `test_rule.sh` compiles it in isolation, so nothing in `rules/` or `check/` changes. Never edit the existing rule. When several rules match, run the closest one: the one sharing the most indicators. List the others.

```bash
$S/test_rule.sh --rule rules/<eid>.<name>.xml --id <eid> <same --attack/--benign list> | tee "$WORK/compare/existing-<eid>.txt"
```

How to read these runs:

- A comparison run's exit 2 is data to report. It does not count toward the 5 iterations, and it is not a Step 6 failure.
- Fix-or-explain applies to two results:
  - the new rule misses an external attack trace of a variant in the brief's scope;
  - the new rule alerts on an external benign trace.

  For each, go back to Step 6 item 2 (a fix is a counted iteration) or explain it under Limits, for example: another variant, inside TLS, a truncated capture. Never drop it from the report.
- The existing rule's misses and false alerts are findings about that rule. They never change this rule's status.
- An existing rule that will not compile or run (another DPI version, a missing attribute) is `not runnable here: <first error line>`. The comparison is then static only.

## 4. What the report shows (Step 8)

`references/final-report.md` has two sections for this: *Results per trace* and *Comparison with existing rules*. They hold:

- every trace with its kind: `generated` (lab capture or crafted) or `external` (repo path, or public URL plus SHA-256);
- each trace's role, the expected result, the alert count of the new rule and of each compared existing rule (`—` where that rule did not run);
- for each compared rule:
  - what it is and how it was found (Step 2 or the re-check);
  - the indicators each rule checks and the variants each covers;
  - where the counts differ, and why;
  - a verdict: `new rule adds coverage`, `equivalent`, `existing rule is better on <trace>`, or `not comparable: <reason>`;
- `None found — searched: …` lines when there was no existing rule or no external trace.

When an existing rule already detects everything the new rule does, the Decision says so: the user may prefer not to merge a duplicate. These sections never change the status rules.
