#!/usr/bin/env python3
"""Check that a rule ships with its attack-and-signal explanation (references/attack-signal.md).

The explanation has seven parts; the last, References, gives the MITRE ATT&CK technique ids and the
CVE ids of the attack (each with its URL), or says "none found — searched: …", and may add a CAPEC line
(CAPEC attack-pattern ids with their capec.mitre.org URLs, or "none found — searched: …"). The rule
file's comment carries a References line naming the same ids, or "none found": an ATT&CK part and a
CVE part, plus an optional CAPEC part, keyed by their leading word in any order.

Usage:
  check_attack_signal.py --report REPORT.md --rule RULE [--rule RULE ...]
  check_attack_signal.py --explanation attack-signal.md

Prints PASS/FAIL per item, then RESULT PASS (exit 0) or RESULT FAIL (exit 2). Exit 1: usage error.
Standard library only. The same file is shipped in every skill's scripts/.
"""

from __future__ import annotations

import argparse
import re
import sys
import xml.dom.minidom
from pathlib import Path

LABELS = ("Attack", "Signal", "Rule logic", "Look-alikes", "Evasions", "Sources", "References")
SECTION = re.compile(r"^##\s+How the attacks? works?\b.*$", re.IGNORECASE | re.MULTILINE)
URL = re.compile(r"https?://[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?::\d+)?(?:[/?#]\S*)?")
# An unfilled template placeholder: "<one sentence>", "<URL fetched in this run>", "<where>".
PLACEHOLDER_RE = re.compile(r"<[a-z][a-z0-9 ,/.'_-]*>")
CODE_SPAN = re.compile(r"`[^`\n]*`")


class _Placeholder:
    """Matches a template placeholder outside inline code: `${jndi:<scheme>://` is notation, not a gap."""

    @staticmethod
    def search(text: str):
        return PLACEHOLDER_RE.search(CODE_SPAN.sub("", text))


PLACEHOLDER = _Placeholder()
# "none found — searched: <where>" with real text after "searched", not the template's "…".
NONE_FOUND = re.compile(r"none found\b.*searched\b[\s:]*[^\s:…)]", re.IGNORECASE)
MIN_TEXT = 15
# Threat-intelligence ids: a loose token finds anything id-shaped, the strict form says whether it is well formed.
REF_KINDS = {
    "ATT&CK": (re.compile(r"(?<![A-Za-z0-9])T\d+(?:\.\d+)?"), re.compile(r"T\d{4}(?:\.\d{3})?"), ("attack.mitre.org/techniques/",), "T1234 or T1234.001"),
    "CVE": (re.compile(r"(?<![A-Za-z0-9])CVE-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*", re.IGNORECASE), re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE), ("cve.org/", "nvd.nist.gov/"), "CVE-YYYY-NNNN"),
}
# Checked when present, never required: CAPEC covers network and DoS attacks poorly, and rules written
# before CAPEC was added carry no CAPEC part. A CAPEC token needs a digit after "CAPEC-": "CAPEC-catalog" in
# a searched list is a word, while "CAPEC-049" and "CAPEC-12a" are malformed ids.
OPTIONAL_REF_KINDS = {
    "CAPEC": (re.compile(r"(?<![A-Za-z0-9])CAPEC-\d[A-Za-z0-9]*", re.IGNORECASE), re.compile(r"CAPEC-[1-9]\d*", re.IGNORECASE), ("capec.mitre.org/data/definitions/",), "CAPEC-123"),
}
ALL_REF_KINDS = {**REF_KINDS, **OPTIONAL_REF_KINDS}
# The keyword that opens a part of a rule's References line; "CVE-2021-…" is an id, not the CVE keyword.
PART_KEY = re.compile(r"(ATT&CK|CAPEC|CVE)(?![A-Za-z0-9-])")
# "CAPEC" opens a part only before an id-like token or "none found": "CVE none found — searched: NVD;
# CAPEC catalog" keeps "CAPEC catalog" in the CVE part, as it was read before CAPEC parts existed.
# "CAPEC: CAPEC-49" opens a part too, and so does "CAPEC none", which then fails for lacking "found".
CAPEC_PART = re.compile(r"(?:\s*:\s*|\s+)(?:CAPEC-|\d|none\b)", re.IGNORECASE)
# How a required part was found before CAPEC parts existed: anywhere on the line, up to the next ";".
# Kept as a fallback so a line written that way ("ATT&CK T1046, CVE none found") still passes.
LEGACY_PART = {"ATT&CK": re.compile(r"ATT&CK\b([^;]*)"), "CVE": re.compile(r"\bCVE\b(?!-)([^;]*)")}


def ref_ids(kind: str, text: str) -> tuple[list[str], list[str]]:
    """(well-formed ids, malformed ids) of one kind in text, URLs left out."""
    loose, strict, _, _ = ALL_REF_KINDS[kind]
    tokens = [t.rstrip(".") for t in loose.findall(URL.sub(" ", text))]
    good = [t.upper() for t in tokens if strict.fullmatch(t)]
    return good, [t for t in tokens if not strict.fullmatch(t)]


def check_reference_line(kind: str, line: str) -> tuple[bool, str]:
    """A report References line: ids each with a URL on the right site, or 'none found — searched: …'."""
    _, _, hosts, shape = ALL_REF_KINDS[kind]
    good, bad = ref_ids(kind, line)
    if not line:
        return False, "no line"
    if PLACEHOLDER.search(line):
        return False, "holds an unfilled placeholder"
    if bad:
        return False, f"malformed id {bad[0]!r} (want {shape})"
    if good:
        if not any(h in u for u in URL.findall(line) for h in hosts):
            return False, f"needs the {' or '.join(h.split('/')[0] for h in hosts)} URL of the id"
        return True, ", ".join(good)
    if NONE_FOUND.search(line):
        return True, "none found — searched"
    return False, "needs an id with its URL, or 'none found — searched: …'"


def reference_line(references: str, kind: str) -> str:
    """The "- <kind>: …" line of a report's **References.** text, or ""."""
    return next((l for l in references.splitlines() if re.match(rf"\s*[-*]?\s*{re.escape(kind)}\s*:", l)), "")


def block_reference_ids(block: str) -> set[str]:
    """The well-formed ids on the References lines of a report block."""
    refs = label_texts(block).get("references", "")
    ids: set[str] = set()
    for kind in ALL_REF_KINDS:
        ids.update(ref_ids(kind, reference_line(refs, kind))[0])
    return ids


def label_texts(block: str) -> dict[str, str]:
    """Text after each bold label, up to the next label."""
    pattern = re.compile(r"\*\*(" + "|".join(re.escape(label) for label in LABELS) + r")\.?\*\*", re.IGNORECASE)
    marks = [(m.start(), m.end(), m.group(1).lower()) for m in pattern.finditer(block)]
    texts: dict[str, str] = {}
    for i, (_, end, name) in enumerate(marks):
        stop = marks[i + 1][0] if i + 1 < len(marks) else len(block)
        texts.setdefault(name, block[end:stop].strip())
    return texts


def check_block(where: str, block: str, out: list[tuple[bool, str]]) -> None:
    texts = label_texts(block)
    for label in LABELS:
        text = texts.get(label.lower(), "")
        filled = not PLACEHOLDER.search(text) and "TODO" not in text
        ok = len(re.sub(r"\s+", " ", text)) >= MIN_TEXT and filled
        detail = "has text" if ok else ("holds an unfilled placeholder" if text and not filled else "missing or empty")
        out.append((ok, f"{where}: **{label}.** {detail}"))
    sources = texts.get("sources", "")
    for kind in ("Attack", "Detection"):
        line = next((l for l in sources.splitlines() if re.match(rf"\s*[-*]?\s*{kind}\s*:", l, re.IGNORECASE)), "")
        if PLACEHOLDER.search(line):
            ok, detail = False, "holds an unfilled placeholder"
        elif kind == "Attack":
            ok = bool(URL.search(line))
            detail = "URL" if ok else ("no line" if not line else "needs a URL to a page that explains the attack")
        else:
            ok = bool(URL.search(line)) or bool(NONE_FOUND.search(line))
            detail = "URL or 'none found — searched'" if ok else ("no line" if not line else "needs a URL or 'none found — searched: …'")
        out.append((ok, f"{where}: Sources {kind}: {detail}"))
    references = texts.get("references", "")
    for kind in ALL_REF_KINDS:
        line = reference_line(references, kind)
        if not line and kind in OPTIONAL_REF_KINDS:
            continue
        ok, detail = check_reference_line(kind, line)
        out.append((ok, f"{where}: References {kind}: {detail}"))


def report_section(text: str) -> str | None:
    """The last matching section: a report backfilled after its run keeps the run's own text above."""
    matches = list(SECTION.finditer(text))
    if not matches:
        return None
    m = matches[-1]
    nxt = re.search(r"^##\s", text[m.end():], re.MULTILINE)
    return text[m.end(): m.end() + nxt.start()] if nxt else text[m.end():]


def subsections(section: str) -> list[tuple[str, str]]:
    parts = re.split(r"^(###\s.*)$", section, flags=re.MULTILINE)
    return [(parts[i].strip(), parts[i + 1]) for i in range(1, len(parts) - 1, 2)]


def rule_id(path: Path) -> str:
    m = re.match(r"(\d+)", path.name)
    return m.group(1) if m else ""


def rule_comments(path: Path, text: str) -> str:
    if path.suffix == ".xml":
        return "\n".join(re.findall(r"<!--(.*?)-->", text, re.DOTALL))
    return "\n".join(l.lstrip()[1:] for l in text.splitlines() if l.lstrip().startswith("#"))


def reference_parts(line: str) -> dict[str, str]:
    """The text of each part of a rule's References line, keyed by the word that opens it.

    The line is split on ";" and a piece that opens with ATT&CK, CAPEC or CVE starts a part; any other
    piece continues the part before it, so "CVE none found — searched: NVD; vendor site" stays one part
    and a CAPEC mentioned inside another part is never read as the CAPEC part. "CAPEC" opens a part
    only when an id or "none found" follows it. The first part of a kind counts."""
    parts: dict[str, str] = {}
    current = None
    for piece in line.split(";"):
        piece = piece.strip()
        m = PART_KEY.match(piece)
        if m and m.group(1) == "CAPEC" and not CAPEC_PART.match(piece, m.end()):
            m = None
        if m and m.group(1) not in parts:
            current = m.group(1)
            parts[current] = piece[m.end():]
        elif current is not None:
            parts[current] += "; " + piece
    return parts


def check_rule_references(name: str, comments: str, report_ids: set[str] | None, out: list[tuple[bool, str]]) -> None:
    """The comment line "References: ATT&CK <ids or none found>; [CAPEC <ids or none found>;] CVE <ids or none found>"."""
    m = re.search(r"\bReferences[ \t]*:[ \t]*(\S[^\n]*)", comments)
    if not m:
        out.append((False, f"{name}: comment References: missing"))
        return
    line = m.group(1).strip()
    if PLACEHOLDER.search(line):
        out.append((False, f"{name}: comment References: holds an unfilled placeholder"))
        return
    named: set[str] = set()
    parts = reference_parts(line)
    for kind in ALL_REF_KINDS:
        part = parts.get(kind)
        if part is None and kind in OPTIONAL_REF_KINDS:
            continue
        if part is None:
            legacy = LEGACY_PART[kind].search(line)
            part = legacy.group(1) if legacy else None
        good, bad = ref_ids(kind, part) if part is not None else ([], [])
        if part is None:
            ok, detail = False, "no part"
        elif bad:
            ok, detail = False, f"malformed id {bad[0]!r} (want {ALL_REF_KINDS[kind][3]})"
        elif good:
            ok, detail = True, ", ".join(good)
        elif re.search(r"none found", part, re.IGNORECASE):
            ok, detail = True, "none found"
        else:
            ok, detail = False, "needs ids or 'none found'"
        named.update(good)
        out.append((ok, f"{name}: comment References {kind}: {detail}"))
    # A CAPEC id anywhere on the line counts, keyed part or not: "ATT&CK T1110.001; CAPEC-49; CVE none
    # found" names CAPEC-49, so it must be well formed and appear in the report.
    capec_good, capec_bad = ref_ids("CAPEC", line)
    part_bad = set(ref_ids("CAPEC", parts["CAPEC"])[1]) if "CAPEC" in parts else set()
    stray = [t for t in capec_bad if t not in part_bad]
    if stray:
        out.append((False, f"{name}: comment References CAPEC: malformed id {stray[0]!r} (want {ALL_REF_KINDS['CAPEC'][3]})"))
    named.update(capec_good)
    if report_ids is not None:
        extra = sorted(named - report_ids)
        ok = not extra
        detail = "ids match the report" if ok else f"names {', '.join(extra)}, which the report's **References.** does not"
        out.append((ok, f"{name}: comment References: {detail}"))


def check_rule(path: Path, out: list[tuple[bool, str]], report_ids: set[str] | None = None) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix == ".xml":
        try:
            xml.dom.minidom.parseString(text.encode("utf-8"))
            out.append((True, f"{path.name}: XML parses"))
        except Exception as exc:  # noqa: BLE001 - any parse error fails the rule
            out.append((False, f"{path.name}: XML does not parse: {exc}"))
    comments = rule_comments(path, text)
    for key in ("Attack", "Signal", "Sources"):
        m = re.search(rf"\b{key}[ \t]*:[ \t]*(\S[^\n]*)", comments)
        text = m.group(1).strip() if m else ""
        ok = len(text) >= 5 and not PLACEHOLDER.search(text)
        detail = "present" if ok else ("holds an unfilled placeholder" if text else "missing")
        if ok and key == "Sources" and not URL.search(text):
            ok, detail = False, "needs at least the URL of a page that explains the attack"
        out.append((ok, f"{path.name}: comment {key}: {detail}"))
    check_rule_references(path.name, comments, report_ids, out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--report", type=Path)
    ap.add_argument("--rule", type=Path, action="append", default=[])
    ap.add_argument("--explanation", type=Path)
    args = ap.parse_args(argv)
    if not args.explanation and not (args.report and args.rule):
        print("Error: give --explanation FILE, or --report FILE with at least one --rule FILE.", file=sys.stderr)
        return 1
    out: list[tuple[bool, str]] = []
    rule_refs: dict[Path, set[str] | None] = {}
    for p in [args.explanation, args.report, *args.rule]:
        if p is not None and not p.is_file():
            print(f"Error: {p} is not a file.", file=sys.stderr)
            return 1
    if args.explanation:
        check_block(args.explanation.name, args.explanation.read_text(encoding="utf-8"), out)
    if args.report:
        section = report_section(args.report.read_text(encoding="utf-8"))
        if section is None:
            out.append((False, f"{args.report.name}: no '## How the attack works and how the rule detects it' section"))
        else:
            subs = subsections(section)
            done: set[str] = set()
            for rule in args.rule:
                rule_refs[rule] = None
                rid = rule_id(rule)
                if subs:
                    match = [(h, b) for h, b in subs if rid and re.search(rf"(?<!\d){rid}(?!\d)", h)]
                    if not match:
                        out.append((False, f"{args.report.name}: no ### subsection names rule {rid or rule.name}"))
                        continue
                    heading, block = match[0]
                else:
                    heading, block = "section", section
                rule_refs[rule] = block_reference_ids(block)
                if heading not in done:
                    check_block(f"{args.report.name} [{heading}]", block, out)
                    done.add(heading)
    for rule in args.rule:
        check_rule(rule, out, rule_refs.get(rule))
    for ok, line in out:
        print(("PASS " if ok else "FAIL ") + line)
    passed = all(ok for ok, _ in out)
    print("RESULT PASS" if passed else "RESULT FAIL")
    return 0 if passed else 2


if __name__ == "__main__":
    sys.exit(main())
