#!/usr/bin/env node
// Build src/generated/attack-us26.json for the ATT&CK NetworkEnterprise-US26 case-study page from the
// runs' committed evidence: the pilot (examples/2026-12-02-attack-us26/evidence/) and batch 2
// (examples/2026-12-05-attack-us26-batch2/, the `batch2` key). Every result on the page comes from here;
// the only hand-typed numbers are the paper's (Table 4 cells, Table 5 rows), kept in the page.
// Only aggregate columns are read: no dataset path, address or flow is copied into the JSON.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const run = path.resolve(site, "../examples/2026-12-02-attack-us26");
const run2 = path.resolve(site, "../examples/2026-12-05-attack-us26-batch2");
const ev = path.join(run, "evidence");
const out = path.join(site, "src/generated/attack-us26.json");

// Minimal CSV/TSV reader: quoted fields may hold the separator (fp/per_sid.csv messages do).
function split(line, sep) {
  const cells = [];
  let cur = "", q = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (q) {
      if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (ch === '"') q = false;
      else cur += ch;
    } else if (ch === '"') q = true;
    else if (ch === sep) { cells.push(cur); cur = ""; }
    else cur += ch;
  }
  cells.push(cur);
  return cells;
}
function table(f, sep, dir = ev) {
  const [head, ...rows] = fs.readFileSync(path.join(dir, f), "utf8").split(/\r?\n/).filter(Boolean);
  const keys = split(head, sep);
  return rows.map((r) => Object.fromEntries(split(r, sep).map((v, i) => [keys[i], v])));
}
const num = (v) => (v === "" || v === undefined || v === "?" ? 0 : Number(v));

// captures.tsv also has pcap and flow-CSV paths on the replay host; they are left out on purpose.
const captures = table("captures.tsv", "\t").map((c) => ({
  name: c.name, technique: c.technique, subtechnique: c.subtechnique === "-" ? "" : c.subtechnique, attack: c.attack, tool: c.tool,
  packets: num(c.packets), pPairs: num(c.P), labelRule: c.label_rule, firstTs: num(c.first_ts), lastTs: num(c.last_ts),
}));
const detection = table("detection.csv", ",").map((d) => ({
  capture: d.capture, ruleset: d.ruleset, alerts: num(d.alerts_total), sids: num(d.sids_gid1), detected: d.detected === "1",
  pFlows: num(d.P_flows), pHitStrict: num(d.P_hit_strict), pHitPair: num(d.P_hit_pair), recallStrict: num(d.P_recall_strict), recallPair: num(d.P_recall_pair),
  onP: num(d.alerts_on_P), onNonP: num(d.alerts_on_nonP), offFlow: num(d.alerts_off_flow),
}));
const table4 = table("table4_compare.csv", ",").map((t) => ({
  technique: t.technique, paperPcaps: num(t.paper_pcaps), pilotPcaps: num(t.pilot_pcaps), ruleset: t.ruleset, paperCell: t.paper_cell, pilotDetected: t.pilot_detected, check: t.check,
}));
const fp = table("fp/summary.csv", ",").map((s) => ({
  ruleset: s.ruleset, engine: s.engine, pcaps: num(s.pcaps_ok) + num(s.pcaps_failed), packets: num(s.packets_analyzed), fpAlertsRaw: num(s.fp_alerts_raw), sids: num(s.sids_gid1),
  pcapsWithAlerts: num(s.pcaps_with_alerts), fpFlows: num(s.fp_flows), fpr: num(s.fpr), mmtDropped: num(s.mmt_reports_dropped), tpCaptures: num(s.tp_captures), tpDetected: num(s.tp_detected),
  tpr: num(s.tpr), tpAlertsRaw: num(s.tp_alerts_raw), fttarFlow: num(s.fttar_flow), fttarRaw: num(s.fttar_raw), gm: num(s.gm),
  fpFlowsPaperScale: num(s.fp_flows_at_paper_scale), fttarRawPaperScale: num(s.fttar_raw_at_paper_scale),
}));
// Per-sid false positives: every sid of ours, and each ET ruleset's three noisiest sids.
const perSid = table("fp/per_sid.csv", ",").map((p) => ({ ruleset: p.ruleset, sid: p.sid, fpAlerts: num(p.fp_alerts), fpFlows: num(p.fp_flows), captures: num(p.captures) }));
const OURS = new Set(["snort", "suricata", "mmt"]);
const fpSids = [...new Set(perSid.map((p) => p.ruleset))].flatMap((rs) => {
  const rows = perSid.filter((p) => p.ruleset === rs).sort((a, b) => b.fpFlows - a.fpFlows);
  return OURS.has(rs) ? rows : rows.slice(0, 3);
});
const denom = Object.fromEntries(table("fp/denominators.csv", ",").map((d) => [d.flows, num(d.all_204)]));
// flows_profile.tsv has one row per flow CSV in the archive, i.e. one per capture the dataset lists.
const datasetCaptures = table("flows_profile.tsv", "\t").length;
const rules = Object.fromEntries(
  [["mmt", "mmt-rules", /\.xml$/], ["snort", "rules", /\.rules$/], ["suricata", "rules-suricata", /\.rules$/]].map(([k, dir, re]) => [
    k, fs.readdirSync(path.join(run, dir)).filter((f) => re.test(f)).sort().map((f) => f.replace(re, "")),
  ]),
);
// Per-sid alert counts on the attack pcaps (runs/<ruleset>/<capture>/counts.tsv); status files are not read.
const fired = {};
for (const rs of fs.readdirSync(path.join(ev, "runs"))) {
  for (const cap of fs.readdirSync(path.join(ev, "runs", rs))) {
    const f = path.join("runs", rs, cap, "counts.tsv");
    if (!fs.existsSync(path.join(ev, f))) continue;
    (fired[rs] ??= {})[cap] = table(f, "\t").map((r) => ({ id: r.sid, n: num(r.alerts) }));
  }
}

// ---- Batch 2 (examples/2026-12-05-attack-us26-batch2/): rules written for 41 captures the archive does not
// hold, so there is no detection to read, only the selection, the rules and the benign-subset false positives.
const ev2 = path.join(run2, "evidence");
const report2 = fs.readFileSync(path.join(run2, "report.md"), "utf8");
const flat = (t) => t.replace(/\s+/g, " ");
const need = (cond, msg) => { if (!cond) throw new Error("build-attack-us26-data: batch 2: " + msg); };
// Every rule id defined in an engine's rule folder, helpers included, and the alerting ones (helpers carry noalert).
const ENGINES = [["mmt", "mmt-rules", /\.xml$/], ["snort", "rules", /\.rules$/], ["suricata", "rules-suricata", /\.rules$/]];
const defined2 = {}, alerting2 = {};
for (const [k, dir, re] of ENGINES) {
  const texts = fs.readdirSync(path.join(run2, dir)).filter((f) => re.test(f)).sort().map((f) => fs.readFileSync(path.join(run2, dir, f), "utf8"));
  if (k === "mmt") {
    const ids = texts.flatMap((t) => [...t.matchAll(/<property\b[^>]*\bproperty_id="(\d+)"/g)].map((m) => m[1]));
    defined2[k] = ids; alerting2[k] = ids;
  } else {
    const lines = texts.flatMap((t) => t.split("\n").filter((l) => /^\s*alert\b/.test(l)));
    const sid = (l) => (l.match(/\bsid\s*:\s*(\d+)\s*;/) || [])[1];
    defined2[k] = lines.map(sid);
    alerting2[k] = lines.filter((l) => !/\bnoalert\s*;/.test(l)).map(sid);
  }
}
// selection.tsv: one row per capture with the dataset's metadata, the paper's Table 4 cells and the rule ids per engine.
// The capture name's prefix is the (sub-)technique; the technique column holds the parent id. "—" is no rule.
const ruleIds = (cell) => (cell === "—" || cell === "-" ? [] : [...new Set(cell.replace(/\(shared with [^)]*\)/g, "").match(/\d+/g) ?? [])]);
const rs3Status = (v) => (v === "●" ? "hit" : v === "○" ? "miss" : "partial");
const captures2 = table("selection.tsv", "\t", ev2).map((c) => ({
  name: c.capture, technique: c.capture.split("-")[0], parent: c.technique, tactic: c.tactic, origin: c.origin, attack: c.attack, tool: c.tool, group: c.group,
  rs: [c.paper_RS1, c.RS2, c.RS3, c.RS4, c.RS5, c.RS6], rs3: rs3Status(c.RS3),
  rules: { mmt: ruleIds(c.mmt_rules), snort: ruleIds(c.snort_sids), suricata: ruleIds(c.suricata_sids) },
}));
const counts2 = Object.fromEntries(ENGINES.map(([k]) => [k, { rules: alerting2[k].length, captures: captures2.filter((c) => c.rules[k].length).length }]));
// The report's summary table states the same counts; a rule added or dropped without updating it fails the build.
const summaryRow = (label) => (report2.split("\n").find((l) => l.startsWith("| " + label)) ?? "").split("|").slice(2, 5).map((x) => Number((x.match(/\d+/) || [])[0]));
const [rulesRow, capsRow] = [summaryRow("Alerting rules"), summaryRow("Captures with at least one rule")];
ENGINES.forEach(([k], i) => {
  need(counts2[k].rules === rulesRow[i], `${k}: ${counts2[k].rules} alerting rules, report.md says ${rulesRow[i]}`);
  need(counts2[k].captures === capsRow[i], `${k}: rules for ${counts2[k].captures} captures, report.md says ${capsRow[i]}`);
});
// False positives on the same CSE-CIC-IDS2018 benign subset as the pilot (same denominators, checked here).
const denom2 = Object.fromEntries(table("fp/denominators.csv", ",", ev2).map((d) => [d.flows, num(d.all_204)]));
need(denom2.one_way === denom.one_way && denom2.bidirectional === denom.bidirectional, "fp/denominators.csv differs from the pilot's benign subset");
const fp2 = table("fp/summary.csv", ",", ev2).map((s) => ({
  ruleset: s.ruleset, engine: s.engine, pcaps: num(s.pcaps_ok) + num(s.pcaps_failed), fpAlertsRaw: num(s.fp_alerts_raw), sids: num(s.sids_gid1),
  pcapsWithAlerts: num(s.pcaps_with_alerts), fpFlows: num(s.fp_flows), fpr: num(s.fpr), fpFlowsBi: num(s.fp_flows_bi), fprBi: num(s.fpr_bi),
}));
// Every sid of ours that raised a false positive (20 rows), noisiest first, with its rule message.
const fpSids2 = table("fp/per_sid.csv", ",", ev2)
  .map((p) => ({ ruleset: p.ruleset, sid: p.sid, fpAlerts: num(p.fp_alerts), fpFlows: num(p.fp_flows), captures: num(p.captures), msg: p.msg }))
  .sort((a, b) => b.fpFlows - a.fpFlows);

// Real-protocol refresh (report.md section 4.1). Which lab produced which kind of trace, and the technique ids its
// traces carry, come from lab/shared/MANIFEST.tsv (lab, mode, real_or_reimpl; the note column is read only for
// ATT&CK ids, never copied: it names lab addresses and trace files).
const sec41 = (() => { const i = report2.indexOf("### 4.1"); need(i >= 0, "report.md has no section 4.1"); const j = report2.indexOf("\n## ", i); return report2.slice(i, j); })();
// A top-level bullet of section 4.1 by its bold label: its text after the label, and its sub-bullets.
function bullet41(label) {
  const lines = sec41.split("\n");
  const i = lines.findIndex((l) => l.startsWith("- **" + label));
  need(i >= 0, `section 4.1 has no "${label}" bullet`);
  let text = lines[i].replace(/^- \*\*[^*]+\*\*\s*/, "");
  const items = [];
  for (let k = i + 1; k < lines.length && /^\s+\S/.test(lines[k]); k++) {
    const sub = lines[k].match(/^\s{2}- (.*)$/);
    if (sub) items.push(sub[1].trim());
    else if (items.length) items[items.length - 1] += " " + lines[k].trim();
    else text += " " + lines[k].trim();
  }
  return { text: text.trim(), items };
}
// The LOIC lab's notes carry no ATT&CK id; section 4.1 names its rules "LOIC-UDP" (T1498.001, the batch's UDP flood captures).
const LAB_TECHNIQUES = { loic: ["T1498.001"] };
need(flat(sec41).includes("LOIC-UDP rule fires on its real trace"), "section 4.1 no longer says the LOIC-UDP rules fire on the loic lab");
const manifest = table("MANIFEST.tsv", "\t", path.join(run2, "lab/shared"));
const labs = [...new Set(manifest.map((m) => m.lab))].map((lab) => {
  const rows = manifest.filter((m) => m.lab === lab);
  const ids = new Set([...(LAB_TECHNIQUES[lab] ?? []), ...rows.flatMap((m) => m.note.match(/\bT\d{4}(?:\.\d{3})?\b/g) ?? [])]);
  const kinds = [...new Set(rows.map((m) => (/^real-tool/.test(m.real_or_reimpl) ? "real tool" : /benign library/.test(m.real_or_reimpl) ? "benign library" : "reimplementation")))];
  return { lab, traces: rows.length, kind: kinds.join(", "), modes: rows.map((m) => m.mode), techniques: [...ids].sort() };
});
// Revised rules and dropped helpers: the rule list at the top of evidence/refresh-diff.md.
const diffMd = fs.readFileSync(path.join(ev2, "refresh-diff.md"), "utf8");
const ENGINE_OF = { MMT: "mmt", Snort: "snort", Suricata: "suricata" };
const revised = [], removed = [];
for (const m of diffMd.split("\n## ")[0].matchAll(/^- (MMT|Snort|Suricata) (.+?)[;.]?$/gm)) {
  const [rev, helper = ""] = m[2].split(/with helpers? /);
  need(/rev 2/.test(rev), "refresh-diff.md rule line without a revision: " + m[0]);
  for (const id of rev.match(/\d+/g).filter((x) => x !== "2")) revised.push({ engine: ENGINE_OF[m[1]], id });
  for (const id of helper.match(/\d+/g) ?? []) removed.push({ engine: ENGINE_OF[m[1]], id });
}
need(revised.length === 4 && flat(sec41).includes("Four rules were revised"), `refresh-diff.md lists ${revised.length} revised rules; section 4.1 says four`);
const addedB = bullet41("One rule added");
const added = [...addedB.text.matchAll(/\b(MMT|Snort|Suricata) (\d+)\b/g)].slice(0, 1).map((m) => ({ engine: ENGINE_OF[m[1]], id: m[2] }));
need(added.length === 1, "section 4.1 names no added rule");
for (const r of [...revised, ...added]) need(defined2[r.engine].includes(r.id), `${r.engine} ${r.id} is not in the rule files`);
for (const r of removed) need(!defined2[r.engine].includes(r.id), `dropped helper ${r.engine} ${r.id} is still in the rule files`);
const refresh = {
  labs, revised, removed, added,
  results: ["Real attack traffic", "Benign traffic"].map((l) => bullet41(l).text),
  expectedMisses: bullet41("Expected misses").items,
  addedNote: addedB.text.split(". ")[0] + ".",
  craftedOnly: bullet41("Still crafted-only").text,
};
const batch2 = {
  techniques: new Set(captures2.map((c) => c.parent)).size, captures: captures2, counts: counts2, fp: fp2, fpSids: fpSids2,
  benignFlows: denom2.one_way, refresh,
};
need(batch2.techniques === 21 && captures2.length === 41, `${batch2.techniques} techniques / ${captures2.length} captures, report.md title says 21 / 41`);
const data = { datasetCaptures, captures, detection, table4, fp, fpSids, benignFlows: denom.one_way, benignFlowsBi: denom.bidirectional, rules, fired, batch2 };
const json = JSON.stringify(data);
// Engine versions such as "Snort 3.7.3.0" look like an IPv4 address, so they are dropped before the check.
const leak = json.replace(/"engine":"[^"]*"/g, "").match(/\.pcapng?\b|~\/datasets|\b\d{1,3}(\.\d{1,3}){3}\b/);
if (leak) throw new Error(`build-attack-us26-data: "${leak[0]}" (a path or address) would reach the page`);
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, json);
console.log(`build-attack-us26-data: ${data.captures.length} of ${datasetCaptures} captures, ${data.detection.length} detection rows, ${data.fp.length} FP rows; batch 2: ${batch2.captures.length} captures, ${batch2.fp.length} FP rows -> ${path.relative(site, out)}`);
