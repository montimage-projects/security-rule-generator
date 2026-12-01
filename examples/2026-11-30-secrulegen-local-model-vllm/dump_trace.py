#!/usr/bin/env python3
"""Dump the checkpoint of a secrulegen run: what the model did, turn by turn.

Usage (in the secrulegen image, whose interpreter has the package):
  /opt/secrulegen/bin/python dump_trace.py WORK_DIR OUT_DIR

WORK_DIR is the run's work dir (secrulegen-run.json and secrulegen-checkpoints.sqlite); it is
copied first, so it can be mounted read-only. Written to OUT_DIR:
  trace.md      every model turn (tokens in/out, finish reason) and tool call, results cut at 600 chars
  timing.tsv    one line per message with the time of the first checkpoint that holds it
  file-ops.tsv  every write_file / edit_file call and whether the replay below applied it
  files/        the last version of each file the model wrote, rebuilt from those calls;
                a path that would leave OUT_DIR is skipped and logged as such in file-ops.tsv
No model call is made: the model name and base URL only let the graph be built.
"""
import json
import os
import shutil
import sys
from pathlib import Path

from secrulegen import RuleAgent

RESULT_LIMIT, ARG_LIMIT = 600, 1200


def text_of(content):
    if isinstance(content, str):
        return content
    return "".join((c.get("text") or "") if isinstance(c, dict) else str(c) for c in content or [])


def _contained(base: Path, path: str) -> Path | None:
    """Resolve a model-issued file path under base, or None when it escapes (mirrors evals._inside)."""
    dest = (base / path.lstrip("/")).resolve()
    return dest if dest.is_relative_to(base) else None


def write_replayed_files(out: str, files: dict) -> list:
    """Materialize each replayed file under OUT_DIR/files; return the paths skipped as escaping."""
    base = (Path(out) / "files").resolve()
    skipped = []
    for path, content in files.items():
        dest = _contained(base, path)
        if dest is None:
            skipped.append(path)
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w") as f:
            f.write(content)
    return skipped


def main(work, out):
    copy = "/tmp/dump-trace-work"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(work, copy)
    thread = json.load(open(os.path.join(copy, "secrulegen-run.json")))["thread_id"]
    graph = RuleAgent("openai:none", base_url="http://127.0.0.1:9/v1", work_dir=copy).build_graph()
    snaps = sorted(graph.get_state_history({"configurable": {"thread_id": thread}}), key=lambda s: s.metadata.get("step", -1))
    first_seen = {}
    for snap in snaps:
        for i, m in enumerate(snap.values.get("messages") or []):
            first_seen.setdefault(getattr(m, "id", None) or i, snap.created_at)
    msgs = snaps[-1].values["messages"]
    results = {m.tool_call_id: m for m in msgs if m.type == "tool"}
    lines, timing, ops = [], [], []
    for i, m in enumerate(msgs):
        ts = first_seen.get(getattr(m, "id", None) or i, "")
        if m.type == "human":
            t = text_of(m.content)
            lines.append(f"### {i} human\n\n" + ("(prompt, %d chars)" % len(t) if i == 0 else "text: " + t) + "\n")
            timing.append((i, ts, "human", "", "", "", ""))
        elif m.type == "tool":
            timing.append((i, ts, "tool", "", "", getattr(m, "status", ""), m.name))
        elif m.type == "ai":
            usage = m.usage_metadata or {}
            finish = (m.response_metadata or {}).get("finish_reason")
            lines.append(f"### {i} model (in={usage.get('input_tokens')} out={usage.get('output_tokens')} finish={finish})\n")
            t = text_of(m.content).strip()
            if t:
                lines.append("text: " + t + "\n")
            for call in m.tool_calls or []:
                shown = dict(call["args"])
                if call["name"] == "write_file" and isinstance(shown.get("content"), str):
                    shown["content"] = "<%d chars>" % len(shown["content"])  # the file itself is under files/
                args = json.dumps(shown)
                if len(args) > ARG_LIMIT:
                    args = args[:ARG_LIMIT] + " [... %d chars cut]" % (len(args) - ARG_LIMIT)
                lines.append(f"call {call['name']}: {args}\n")
                if call["name"] in ("write_file", "edit_file"):
                    ops.append((i, call["name"], call["args"], call["id"]))
            for call in m.tool_calls or []:
                result = results.get(call["id"])
                if result is not None:
                    lines.append(f"result ({result.name}): " + text_of(result.content).strip()[:RESULT_LIMIT].replace("\n", "\n    ") + "\n")
            timing.append((i, ts, "model", usage.get("input_tokens"), usage.get("output_tokens"), finish, ",".join(c["name"] for c in m.tool_calls or [])))
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "trace.md"), "w") as f:
        f.write("\n".join(lines))
    with open(os.path.join(out, "timing.tsv"), "w") as f:
        f.write("index\tfirst_checkpoint_utc\ttype\ttokens_in\ttokens_out\tfinish_or_status\ttools\n")
        for row in timing:
            f.write("\t".join("" if v is None else str(v) for v in row) + "\n")
    # Replay the file writes, skipping a call whose tool result is an error.
    files, log = {}, []
    base = (Path(out) / "files").resolve()
    for i, name, args, call_id in ops:
        result = results.get(call_id)
        answer = text_of(result.content) if result is not None else "(no result)"
        path = args.get("file_path") or args.get("path") or "?"
        ok = result is not None and getattr(result, "status", "success") != "error" and not answer.lower().startswith("error")
        if ok and _contained(base, path) is None:
            ok, answer = False, "replay: the path leaves OUT_DIR | " + answer
        if ok and name == "write_file":
            files[path] = args.get("content", "")
        elif ok and path in files and args.get("old_string", "") in files[path]:
            count = -1 if args.get("replace_all") else 1
            files[path] = files[path].replace(args["old_string"], args.get("new_string", ""), count)
        elif ok:
            ok, answer = False, "replay: the file or the old string is not from a write_file of this run | " + answer
        log.append(f"{i}\t{name}\t{path}\t{'applied' if ok else 'skipped'}\t{answer[:160]!r}")
    with open(os.path.join(out, "file-ops.tsv"), "w") as f:
        f.write("index\ttool\tpath\treplay\ttool_result\n" + "\n".join(log) + "\n")
    skipped = write_replayed_files(out, files)
    print(f"messages={len(msgs)} first={snaps[0].created_at} last={snaps[-1].created_at}")
    print("files:", *sorted(files), sep="\n  ")
    if skipped:
        print("skipped (path leaves OUT_DIR):", *sorted(skipped), sep="\n  ")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
