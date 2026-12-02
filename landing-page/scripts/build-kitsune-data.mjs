#!/usr/bin/env node
// Build src/generated/kitsune.json for the Kitsune case-study page from the run's committed
// evidence (examples/2026-12-02-kitsune/evidence/). Every number on the page comes from here;
// nothing is typed by hand except the paper's Fig. 9 values, which live in the page itself.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ev = path.resolve(site, "../examples/2026-12-02-kitsune/evidence");
const out = path.join(site, "src/generated/kitsune.json");

const lines = (f) => fs.readFileSync(path.join(ev, f), "utf8").split(/\r?\n/).filter(Boolean);
function table(f, sep) {
  const [head, ...rows] = lines(f);
  const keys = head.split(sep);
  return rows.map((r) => Object.fromEntries(r.split(sep).map((v, i) => [keys[i], v])));
}
const num = (v) => (v === "" || v === undefined ? null : Number(v));

const captures = table("captures.tsv", "\t").map((c) => ({
  name: c.name, packets: num(c.packets), attack: num(c.n_attack), firstAttack: num(c.first_attack), split: num(c.split), splitRule: c.split_rule,
}));
const cut = Object.fromEntries(table("cut_frames.tsv", "\t").map((c) => [c.capture, { sample: num(c.pkts), cut: num(c.cut) }]));
const score = (f) => table(f, ",").map((s) => ({ capture: s.capture, ruleset: s.ruleset, attribution: s.attribution, tp: num(s.tp), fn: num(s.fn), fp: num(s.fp), tn: num(s.tn), tpr: num(s.tpr), fpr: num(s.fpr), auc: num(s.auc_binary) }));
const detection = (f) => table(f, ",").map((d) => ({
  capture: d.capture, ruleset: d.ruleset, alerts: num(d.alerts_total), train: num(d.alerts_train), exec: num(d.alerts_exec), beforeAttack: num(d.alerts_before_attack),
  benignPkts: num(d.alerts_benign_pkts), ttfa: num(d.time_to_first_alert_s), detected: d.detected_attack === "True",
}));
const fired = {};
for (const rs of fs.readdirSync(path.join(ev, "runs"))) {
  for (const cap of fs.readdirSync(path.join(ev, "runs", rs))) {
    const f = path.join(ev, "runs", rs, cap, "counts.tsv");
    if (!fs.existsSync(f)) continue;
    (fired[rs] ??= {})[cap] = fs.readFileSync(f, "utf8").split(/\r?\n/).filter(Boolean).map((l) => { const [id, n] = l.split("\t"); return { id, n: Number(n) }; });
  }
}
const data = {
  captures: captures.map((c) => ({ ...c, cut: cut[c.name] ?? null })),
  scores: score("scores.csv"),
  scoresRepaired: score("scores-repaired.csv"),
  detection: detection("detection.csv"),
  detectionRepaired: detection("detection-repaired.csv"),
  fired,
};
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, JSON.stringify(data));
console.log(`build-kitsune-data: ${data.captures.length} captures, ${data.scores.length} score rows, ${data.scoresRepaired.length} repaired rows -> ${path.relative(site, out)}`);
