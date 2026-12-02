#!/usr/bin/env node
// Build src/generated/attack-us26.json for the ATT&CK NetworkEnterprise-US26 case-study page from the
// run's committed evidence (examples/2026-12-02-attack-us26/evidence/). Every result on the page comes
// from here; the only hand-typed numbers are the paper's (Table 4 cells, Table 5 rows), kept in the page.
// Only aggregate columns are read: no dataset path, address or flow is copied into the JSON.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const run = path.resolve(site, "../examples/2026-12-02-attack-us26");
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
function table(f, sep) {
  const [head, ...rows] = fs.readFileSync(path.join(ev, f), "utf8").split(/\r?\n/).filter(Boolean);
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
const data = { datasetCaptures, captures, detection, table4, fp, fpSids, benignFlows: denom.one_way, benignFlowsBi: denom.bidirectional, rules, fired };
const json = JSON.stringify(data);
// Engine versions such as "Snort 3.7.3.0" look like an IPv4 address, so they are dropped before the check.
const leak = json.replace(/"engine":"[^"]*"/g, "").match(/\.pcapng?\b|~\/datasets|\b\d{1,3}(\.\d{1,3}){3}\b/);
if (leak) throw new Error(`build-attack-us26-data: "${leak[0]}" (a path or address) would reach the page`);
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, json);
console.log(`build-attack-us26-data: ${data.captures.length} of ${datasetCaptures} captures, ${data.detection.length} detection rows, ${data.fp.length} FP rows -> ${path.relative(site, out)}`);
