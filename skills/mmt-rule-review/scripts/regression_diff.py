#!/usr/bin/env python3
"""Compare two regression_snapshot.sh directories: before (original rule) and after (fixed rule).

Usage:
  regression_diff.py --before DIR --after DIR --id N [--classes FILE]

Two questions, answered separately:
  1. OTHER rules. Any alert line of a rule other than N that differs between
     the snapshots is a regression of the fix: FAIL.
  2. The REVIEWED rule N. Every stock check on which rule N alerts, before or
     after, is listed with both counts and must be classed in the --classes
     file, one "<check name> attack|benign" per line ('#' starts a comment):
       attack check, fewer alerts after  -> PARTIAL (recall loss on an upstream check)
       benign check, fewer alerts after  -> removed false positives (reported, not a failure)
       benign check, more alerts after   -> FAIL (the fix adds false positives)
       check not classed                 -> FAIL (classify it)
     A check whose leading dotted id prefix contains the reviewed id (1.ssh_brute
     for rule 1, 34.35.36.user_agent for rule 35) is that rule's own attack
     check: classing it 'benign' would hide recall loss as removed false
     positives, so the class is refused -> FAIL CLASS_CONFLICT.
     Each check whose rule-N lines changed is printed as "EXPECT check/expect/<check>.csv":
     the expect files an upstream pull request has to update.

Output: PASS|FAIL|NOTE lines, one "CHECK <name> <class> <before> <after>" line
per check carrying rule N, then one verdict line:
  VERDICT COMPLETE           nothing lost
  VERDICT PARTIAL (<codes>)  RECALL_LOSS
  VERDICT FAIL (<codes>)     OTHER_RULE_CHANGED, UNCLASSED_CHECK, NEW_FALSE_POSITIVE,
                             SNAPSHOT_MISMATCH (a check present in only one snapshot),
                             CLASS_CONFLICT (a check naming the reviewed rule classed benign)
The status of a review is the worst of this verdict and recall_guard.sh's.

Exit codes: 0 = COMPLETE, 2 = PARTIAL or FAIL, 1 = usage or input error.
"""
import argparse
import collections
import os
import re
import sys

FAIL_CODES = ("SNAPSHOT_MISMATCH", "OTHER_RULE_CHANGED", "UNCLASSED_CHECK", "NEW_FALSE_POSITIVE", "CLASS_CONFLICT")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        sys.stderr.write("Error: %s. Run '%s --help' for usage.\n" % (message, self.prog))
        sys.exit(1)


def die(message):
    sys.stderr.write("Error: %s\n" % message)
    sys.exit(1)


def load_snapshot(directory, flag):
    """Return {check name: {rule id: Counter of alert lines}}."""
    if not os.path.isdir(directory):
        die("%s is not a directory; pass a directory written by regression_snapshot.sh --out" % flag)
    snapshot = {}
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".txt"):
            continue
        by_rule = collections.defaultdict(collections.Counter)
        with open(os.path.join(directory, name), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.rstrip("\n")
                if line:
                    by_rule[line.split(",", 1)[0]][line] += 1
        snapshot[name[:-len(".txt")]] = by_rule
    if not snapshot:
        die("%s holds no <check>.txt file; run regression_snapshot.sh --out first" % flag)
    return snapshot


def load_classes(path):
    classes = {}
    if not path:
        return classes
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        die("cannot read --classes: %s" % exc)
    for number, line in enumerate(lines, 1):
        fields = line.split("#", 1)[0].split()
        if not fields:
            continue
        if len(fields) != 2 or fields[1] not in ("attack", "benign"):
            die("--classes line %d: expected '<check name> attack|benign'" % number)
        classes[fields[0]] = fields[1]
    return classes


def total(counter):
    return sum(counter.values())


def leading_ids(check):
    """The rule ids a check name starts with: '1.ssh_brute' -> {'1'},
    '34.35.36.user_agent' -> {'34', '35', '36'}, 'web' -> {}."""
    match = re.match(r"\d+(?:\.\d+)*", check)
    return set(match.group(0).split(".")) if match else set()


def main():
    parser = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--before", required=True, help="snapshot taken with the original rule")
    parser.add_argument("--after", required=True, help="snapshot taken with the fixed rule (--replace)")
    parser.add_argument("--id", required=True, type=int, help="property_id of the reviewed rule")
    parser.add_argument("--classes", help="file classing each check that carries the reviewed rule: '<check name> attack|benign'")
    args = parser.parse_args()
    before = load_snapshot(args.before, "--before")
    after = load_snapshot(args.after, "--after")
    classes = load_classes(args.classes)
    reviewed = str(args.id)
    codes = []

    def fail(tag, text, code):
        print("FAIL %-9s %s (%s)" % (tag, text, code))
        if code not in codes:
            codes.append(code)

    one_sided = sorted(set(before) ^ set(after))
    for check in one_sided:
        side = "before" if check in before else "after"
        fail("snapshot", "check '%s' is only in the %s snapshot; take both snapshots on the same test bed" % (check, side), "SNAPSHOT_MISMATCH")
    common = sorted(set(before) & set(after))
    if not one_sided:
        print("PASS %-9s %d check(s) in both snapshots" % ("snapshot", len(common)))

    # 1. other rules must be untouched
    others_changed = 0
    for check in common:
        for rule in sorted(set(before[check]) | set(after[check]), key=lambda r: (len(r), r)):
            if rule == reviewed or before[check][rule] == after[check][rule]:
                continue
            others_changed += 1
            was, now = total(before[check][rule]), total(after[check][rule])
            what = "newly fires" if was == 0 else "no longer fires" if now == 0 else "alerts changed"
            fail("other", "%s: rule %s %s, %d -> %d alert line(s)" % (check, rule, what, was, now), "OTHER_RULE_CHANGED")
    if not others_changed:
        print("PASS %-9s no alert line of any other rule changed" % "other")

    # 2. the reviewed rule, check by check
    carrying = [c for c in common if before[c][reviewed] or after[c][reviewed]]
    expect_updates = []
    print("-- rule %s on the stock checks (before = original rule, after = fixed rule)" % reviewed)
    print("--    %-48s %-7s %6s %6s" % ("check", "class", "before", "after"))
    for check in carrying:
        print("CHECK %-48s %-7s %6d %6d" % (check, classes.get(check, "-"), total(before[check][reviewed]), total(after[check][reviewed])))
    if not carrying:
        print("NOTE %-9s rule %s alerts on no stock check, before or after: the stock suite says nothing about its recall" % ("reviewed", reviewed))
    conflicted = set()
    for check in sorted(classes):
        if classes[check] == "benign" and reviewed in leading_ids(check):
            conflicted.add(check)
            fail("reviewed", "%s: classed benign but the check's own id prefix contains the reviewed rule %s; a benign class on the rule's attack check would hide recall loss as removed false positives" % (check, reviewed), "CLASS_CONFLICT")
    for check in carrying:
        was, now = total(before[check][reviewed]), total(after[check][reviewed])
        kind = classes.get(check)
        if before[check][reviewed] != after[check][reviewed]:
            expect_updates.append(check)
        if check in conflicted:
            continue
        if kind is None:
            fail("reviewed", "%s: %d -> %d, check not classed; add '%s attack' or '%s benign' to the --classes file" % (check, was, now, check, check), "UNCLASSED_CHECK")
        elif kind == "attack" and now < was:
            fail("reviewed", "%s: attack check, %d -> %d alert(s), recall lost on an upstream check" % (check, was, now), "RECALL_LOSS")
        elif kind == "benign" and now > was:
            fail("reviewed", "%s: benign check, %d -> %d alert(s), the fix adds false positives" % (check, was, now), "NEW_FALSE_POSITIVE")
        elif kind == "benign" and now < was:
            print("NOTE %-9s %s: benign check, %d -> %d alert(s), removed false positive(s)" % ("reviewed", check, was, now))
        elif now != was:
            print("NOTE %-9s %s: attack check, %d -> %d alert(s), more alerts than before" % ("reviewed", check, was, now))
        elif before[check][reviewed] != after[check][reviewed]:
            print("NOTE %-9s %s: %s check, same count (%d) but the alert content changed" % ("reviewed", check, kind, was))
        else:
            print("PASS %-9s %s: %s check, %d -> %d alert(s)" % ("reviewed", check, kind, was, now))
    for check in expect_updates:
        print("EXPECT check/expect/%s.csv" % check)

    if not codes:
        print("VERDICT COMPLETE")
        return 0
    status = "FAIL" if any(code in FAIL_CODES for code in codes) else "PARTIAL"
    print("VERDICT %s (%s)" % (status, ", ".join(codes)))
    return 2


if __name__ == "__main__":
    sys.exit(main())
