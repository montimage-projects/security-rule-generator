#!/usr/bin/env python3
"""Validate a rule-feedback report, or build a minimal one from a plain sentence.

The report is untrusted input. This script reads the published schema
(assets/rule-feedback.schema.json) and interprets it, so the validator and the
schema cannot drift; a schema keyword outside the supported subset stops the
run instead of being ignored. Standard library only.

Usage:
  validate_feedback.py REPORT.json [--root DIR] [--original RULE.xml] [--schema FILE]
  validate_feedback.py --from-text "review and fix the rule 96, so many false positive" [--out FILE]
  validate_feedback.py --from-text - [--out FILE]  # SENTENCE read from stdin

Checks on a report (one line each: PASS, WARN, NOTE or FAIL <CODE> <where>: <why>):
  SCHEMA             the report does not match the schema (where = JSON pointer)
  PATH_TRAVERSAL     a path holds a '..' segment
  PATH_OUTSIDE_ROOT  a path resolves (symlinks followed) outside --root
                     (default: the directory of the report)
  XML_MISMATCH       rule.xml differs from the --original rule file; the XML of a
                     report is only compared, never compiled
  PUBLIC_ADDRESS     (WARN) a public IP address; replace it before sharing
  MISSING_FILE       (WARN) a pcap path stays inside the work directory but no
                     file sits there; use only traces that exist
  MISSING_EVIDENCE   (WARN) optional evidence a richer report would add
The last line is "RESULT VALID" or "RESULT INVALID".

--from-text turns one sentence into a minimal report: the rule id comes from
"rule <n>", the type from words such as "false positive", "missed", "noisy",
"slow", "crash". When the id or the type cannot be told, nothing is written and
the message says what is missing. Pass the sentence as '-' to read it from
stdin, so shell quoting cannot eat characters such as '$' or backticks.

Exit codes: 0 = valid (warnings allowed) or report built, 2 = invalid report or
ambiguous sentence, 1 = usage or environment error (unreadable file, schema
with an unsupported keyword).
"""

import argparse
import ipaddress
import json
import os
import re
import sys

MAX_REPORT_BYTES = 1024 * 1024
# The subset of JSON Schema 2020-12 this interpreter implements, and the
# annotations it may skip. Any other keyword is an error: see check_schema().
VALIDATION_KEYWORDS = {
    "type",
    "required",
    "enum",
    "properties",
    "items",
    "additionalProperties",
    "pattern",
    "minimum",
    "maxLength",
    "maxItems",
}
ANNOTATION_KEYWORDS = {"$schema", "$id", "title", "description", "default"}
TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "integer": int,
    "boolean": bool,
}
TYPE_WORDS = {
    "false_positive": [
        r"false[\s-]*positives?",
        r"false[\s-]*(?:alarm|alert)s?",
        r"\bfps?\b",
        r"\b(?:benign|legitimate|legit)\b",
        r"should(?:n't| not) (?:alert|fire|trigger)",
    ],
    "false_negative": [
        r"false[\s-]*negatives?",
        r"\bmiss(?:ed|es|ing)?\b",
        r"\bundetected\b",
        r"\bnot (?:detected|caught)\b",
        r"(?:does|did|do)(?:n't| not) (?:detect|catch|alert|fire|trigger)",
        r"\bno alerts?\b",
        r"\bfns?\b",
        r"fails? to (?:detect|alert|fire|trigger)",
    ],
    "noisy": [
        r"\bnois[ye]\b",
        r"too many alerts",
        r"alert (?:storm|flood)",
        r"\bduplicated? alerts?\b",
    ],
    "performance": [
        r"\bslow\b",
        r"\bperformance\b",
        r"\bcpu\b",
        r"\bmemory\b",
        r"\blatency\b",
        r"packet (?:loss|drops?)",
    ],
    "crash": [r"\bcrash", r"\bseg(?:mentation )?fault", r"\bsigsegv\b", r"core dump"],
}
RULE_ID_RE = re.compile(
    r"\b(?:rules?(?:\s+(?:id|number|no\.?))?|property_id)\s*[#:=]?\s*\"?(\d+(?:\s*(?:,|and|&|/)\s*#?\d+)*)",
    re.IGNORECASE,
)
IPV4_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)
OPTIONAL_EVIDENCE = [
    (("report", "text"), "the complaint in the reporter's words"),
    (
        ("evidence", "pcaps"),
        "captures that reproduce the complaint; without them the review finds its own traces",
    ),
    (("evidence", "alert_counts"), "alert counts over time, to size the problem"),
    (
        ("evidence", "sample_alerts"),
        "a few alerts, to see which traffic fires the rule",
    ),
    (
        ("environment", "engine_version"),
        "the engine version, to fetch the matching original rule",
    ),
]


class SchemaError(Exception):
    """The schema file itself cannot be interpreted."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        sys.stderr.write(f"Error: {message}. Run '{self.prog} --help' for usage.\n")
        sys.exit(1)


def die(message):
    sys.stderr.write(f"Error: {message}\n")
    sys.exit(1)


def check_schema(schema, where="#"):
    """Refuse a schema this interpreter would only half apply."""
    if not isinstance(schema, dict):
        raise SchemaError(f"{where}: a schema must be an object")
    for key in schema:
        if key not in VALIDATION_KEYWORDS and key not in ANNOTATION_KEYWORDS:
            raise SchemaError(
                "{}: schema keyword '{}' is not supported by this validator "
                "(supported: {}). Extend validate_feedback.py together with the schema.".format(
                    where, key, ", ".join(sorted(VALIDATION_KEYWORDS))
                )
            )
    if "type" in schema and schema["type"] not in TYPES:
        raise SchemaError(
            "{}: type '{}' is not supported (supported: {})".format(
                where, schema["type"], ", ".join(sorted(TYPES))
            )
        )
    if not isinstance(schema.get("additionalProperties", True), bool):
        raise SchemaError(f"{where}: additionalProperties must be true or false")
    for name, sub in schema.get("properties", {}).items():
        check_schema(sub, f"{where}/properties/{name}")
    if "items" in schema:
        check_schema(schema["items"], where + "/items")


def validate(value, schema, where, errors):
    """Append (pointer, message) to errors for every schema violation in value."""
    wanted = schema.get("type")
    if wanted:
        ok = isinstance(value, TYPES[wanted]) and not (
            wanted == "integer" and isinstance(value, bool)
        )
        if not ok:
            errors.append((where, f"must be of type {wanted}"))
            return
    if "enum" in schema and value not in schema["enum"]:
        errors.append(
            (
                where,
                "must be one of: {}".format(", ".join(str(v) for v in schema["enum"])),
            )
        )
    if isinstance(value, int) and "minimum" in schema and value < schema["minimum"]:
        errors.append((where, "must be >= {}".format(schema["minimum"])))
    if isinstance(value, str):
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append((where, f"is longer than {schema['maxLength']:d} characters"))
        if "pattern" in schema:
            # JSON Schema anchors: a trailing '$' means the end of the string (\Z), not
            # re.search's before-the-final-newline $ — a value must not pass on a newline.
            pattern = schema["pattern"]
            if pattern.endswith("$") and not pattern.endswith("\\$"):
                pattern = pattern[:-1] + "\\Z"
            if not re.search(pattern, value):
                errors.append(
                    (where, "does not match the pattern {}".format(schema["pattern"]))
                )
    if (
        isinstance(value, list)
        and "maxItems" in schema
        and len(value) > schema["maxItems"]
    ):
        errors.append((where, f"has more than {schema['maxItems']:d} items"))
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                errors.append((f"{where}/{name}", "is required"))
        for name, sub in value.items():
            if name in props:
                validate(sub, props[name], f"{where}/{name}", errors)
            elif schema.get("additionalProperties", True) is False:
                errors.append(
                    (
                        f"{where}/{name}",
                        "is not a known field (allowed: {})".format(
                            ", ".join(sorted(props))
                        ),
                    )
                )
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            validate(item, schema["items"], f"{where}/{i:d}", errors)


def load_schema(path):
    try:
        with open(path, encoding="utf-8") as fh:
            schema = json.load(fh)
    except (OSError, ValueError) as exc:
        die(f"cannot read the schema {path}: {exc}")
    try:
        check_schema(schema)
    except SchemaError as exc:
        die(str(exc))
    return schema


def check_path(path, root, confine):
    """Return (code, message) when a report path may not be used, else None.

    confine=False is for a file name inside the origin repository: it is never
    opened here, so it only has to be relative and free of '..'.
    """
    if "\x00" in path:
        return ("PATH_TRAVERSAL", "holds a NUL byte")
    if ".." in re.split(r"[\\/]", path):
        return (
            "PATH_TRAVERSAL",
            "holds a '..' segment; give a path below the work directory",
        )
    if not confine:
        if os.path.isabs(path):
            return (
                "PATH_OUTSIDE_ROOT",
                "is absolute; give the path relative to the origin repository",
            )
        return None
    root_real = os.path.realpath(root)
    real = os.path.realpath(os.path.join(root_real, path))
    if real != root_real and not real.startswith(root_real + os.sep):
        return (
            "PATH_OUTSIDE_ROOT",
            "resolves outside the work directory (--root); copy the file into it",
        )
    return None


def report_paths(report):
    """Yield (pointer, path, confine) for every path field of a schema-valid report."""
    rule = report["rule"]
    if "file" in rule:
        yield "/rule/file", rule["file"], rule.get("origin", "upstream") == "generated"
    for i, pcap in enumerate(report.get("evidence", {}).get("pcaps", [])):
        yield f"/evidence/pcaps/{i:d}/path", pcap["path"], True


def strings(value, where=""):
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, dict):
        for key, sub in value.items():
            yield from strings(sub, f"{where}/{key}")
    elif isinstance(value, list):
        for i, sub in enumerate(value):
            yield from strings(sub, f"{where}/{i:d}")


def public_address_fields(report):
    """JSON pointers of the string fields holding a globally routable IP address."""
    hits = []
    for where, text in strings(report):
        for token in IPV4_RE.findall(text) + IPV6_RE.findall(text):
            try:
                address = ipaddress.ip_address(token)
            except ValueError:
                continue
            if address.is_global:
                hits.append(where)
                break
    return hits


def normalise_xml(text):
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").split("\n")]
    return "\n".join(lines).strip("\n")


def validate_report(args):
    schema = load_schema(args.schema)
    try:
        if os.path.getsize(args.report) > MAX_REPORT_BYTES:
            print(
                f"FAIL SCHEMA /: the report is larger than {MAX_REPORT_BYTES:d} bytes; send captures as files, not inline"
            )
            print("RESULT INVALID (1 error(s))")
            return 2
        with open(args.report, encoding="utf-8") as fh:
            raw = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        die(f"cannot read the report {args.report}: {exc}")
    root = args.root or os.path.dirname(os.path.abspath(args.report))
    if not os.path.isdir(root):
        die(f"--root {root} is not a directory")
    original = None
    if args.original:
        try:
            with open(args.original, encoding="utf-8") as fh:
                original = fh.read()
        except (OSError, UnicodeDecodeError) as exc:
            die(f"cannot read --original {args.original}: {exc}")

    failures, warnings = [], []
    try:
        report = json.loads(raw)
    except ValueError as exc:
        report = None
        failures.append(("SCHEMA", "/", f"is not valid JSON ({exc})"))
    if report is not None:
        errors = []
        validate(report, schema, "", errors)
        failures += [("SCHEMA", where or "/", why) for where, why in errors]
    if report is not None and not failures:
        print(
            f"PASS schema rule {report['rule']['id']:d}, type {report['report']['type']}, schema_version {report['schema_version']:d}"
        )
        for where, path, confine in report_paths(report):
            problem = check_path(path, root, confine)
            if problem:
                failures.append((problem[0], where, problem[1]))
            elif confine and not os.path.exists(
                os.path.join(os.path.realpath(root), path)
            ):
                warnings.append(
                    ("MISSING_FILE", where, "no such file below the work directory")
                )
        if not any(code.startswith("PATH_") for code, _, _ in failures):
            print("PASS paths every path stays inside the work directory")
        xml = report["rule"].get("xml")
        if original is None:
            pass
        elif xml is None:
            print(
                "NOTE xml the report carries no rule.xml: nothing to compare with --original"
            )
        elif normalise_xml(xml) == normalise_xml(original):
            print("PASS xml rule.xml is identical to the original")
        else:
            failures.append(
                (
                    "XML_MISMATCH",
                    "/rule/xml",
                    (
                        "differs from the --original rule; the reporter runs a modified or older rule. "
                        "Stop, or review the original only after the operator confirms"
                    ),
                )
            )
        for where in public_address_fields(report):
            warnings.append(
                (
                    "PUBLIC_ADDRESS",
                    where,
                    "holds a public IP address; replace it with a documentation address before it is shared",
                )
            )
        for keys, gain in OPTIONAL_EVIDENCE:
            node = report
            for key in keys:
                node = node.get(key) if isinstance(node, dict) else None
            if not node:
                warnings.append(
                    ("MISSING_EVIDENCE", ".".join(keys), "optional: " + gain)
                )
    for code, where, why in warnings:
        print(f"WARN {code} {where}: {why}")
    for code, where, why in failures:
        print(f"FAIL {code} {where}: {why}")
    if failures:
        print(f"RESULT INVALID ({len(failures):d} error(s))")
        return 2
    print(f"RESULT VALID ({len(warnings):d} warning(s))")
    return 0


def classify(text):
    """Return (rule ids, report types) the sentence names."""
    ids = []
    for match in RULE_ID_RE.finditer(text):
        for number in re.findall(r"\d+", match.group(1)):
            if int(number) not in ids:
                ids.append(int(number))
    lowered = text.lower()
    types = [
        name
        for name, words in TYPE_WORDS.items()
        if any(re.search(word, lowered) for word in words)
    ]
    # "so noisy, all false positives" is a false-positive complaint: noisy alone
    # means the alerts are true but too many.
    if set(types) == {"false_positive", "noisy"}:
        types = ["false_positive"]
    return ids, types


def from_text(args):
    schema = load_schema(args.schema)
    ids, types = classify(args.from_text)
    missing = []
    if not ids:
        missing.append("no rule id found: name it as 'rule <n>'")
    elif len(ids) > 1:
        missing.append(
            "several rules named ({}): send one request per rule".format(
                ", ".join(str(i) for i in ids)
            )
        )
    known = ", ".join(schema["properties"]["report"]["properties"]["type"]["enum"])
    if not types:
        missing.append(
            f"the kind of complaint is not clear: say one of {known} (for example 'false positive' or 'missed attack')"
        )
    elif len(types) > 1:
        missing.append(
            "the sentence reads as several kinds of complaint ({}): say which one".format(
                ", ".join(types)
            )
        )
    report = None
    if not missing:
        report = {
            "schema_version": 1,
            "rule": {"id": ids[0]},
            "report": {"type": types[0], "text": args.from_text},
        }
        errors = []
        validate(report, schema, "", errors)
        missing += [f"{where} {why}" for where, why in errors]
    if missing:
        for line in missing:
            sys.stderr.write(f"FAIL AMBIGUOUS_REQUEST {line}\n")
        return 2
    body = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(body)
        except OSError as exc:
            die(f"cannot write --out {args.out}: {exc}")
        print(
            f"PASS from-text rule {ids[0]:d}, type {types[0]} -> {os.path.basename(args.out)}"
        )
    else:
        sys.stdout.write(body)
    return 0


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    parser = Parser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "report", nargs="?", help="rule-feedback report (JSON) to validate"
    )
    parser.add_argument(
        "--root",
        help="work directory every report path must stay inside (default: the report's directory)",
    )
    parser.add_argument(
        "--original",
        help="the original rule XML, fetched from the declared origin; rule.xml is compared with it",
    )
    parser.add_argument(
        "--schema",
        default=os.path.join(here, "..", "assets", "rule-feedback.schema.json"),
        help="schema file (default: assets/rule-feedback.schema.json of this skill)",
    )
    parser.add_argument(
        "--from-text",
        metavar="SENTENCE",
        help="build a minimal report from a plain request instead of validating one ('-' reads the sentence from stdin)",
    )
    parser.add_argument(
        "--out",
        help="with --from-text: write the report to this file instead of stdout",
    )
    args = parser.parse_args()
    if args.from_text is not None:
        if args.report or args.root or args.original:
            parser.error(
                "--from-text builds a report; it takes no REPORT, --root or --original"
            )
        if args.from_text == "-":
            args.from_text = sys.stdin.read().rstrip("\n")
        return from_text(args)
    if not args.report:
        parser.error('give a REPORT.json to validate, or --from-text "<sentence>"')
    if args.out:
        parser.error("--out only applies to --from-text")
    return validate_report(args)


if __name__ == "__main__":
    sys.exit(main())
