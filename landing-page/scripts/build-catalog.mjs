#!/usr/bin/env node
// Build the rule catalog from the repo's example runs.
//
// Reads  ../examples/<run>/rules/*.{xml,rules} and ../examples/<run>/<sub>/rules/*
// Writes src/generated/catalog.json  (metadata + rule text, imported by the catalog page)
//        public/rules/<path>          (a copy of each rule file and its licence files, for download)
//
// Every field comes from a file in the repo: the rule itself, the run's report.md (summary, limits,
// sources), examples/README.md's run table, or the files next to them. Nothing is typed by hand.
// Only the rule files and their licence notices are published: traces, reports, logs and
// provenance files stay in the repo and are sent on request.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const site = path.resolve(here, "..");
const repo = path.resolve(site, "..");
const examples = path.join(repo, "examples");
const outJson = path.join(site, "src/generated/catalog.json");
const outFiles = path.join(site, "public/rules");
const refsFile = path.join(site, "data/attack-references.json");

const rel = (abs) => path.relative(repo, abs).split(path.sep).join("/");
const read = (p) => (fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "");
const SKILLS = ["mmt-rule-generator", "snort-rule-generator", "suricata-rule-generator", "suricata-to-mmt-rule", "snort-to-mmt-rule"];

// ---- examples/README.md run table: | Date | [Title](folder/) — `skill` | Result | Rule |
function readRunTable() {
  const runs = {};
  for (const line of read(path.join(examples, "README.md")).split("\n")) {
    const m = line.match(/^\|\s*(\d{4}-\d{2}-\d{2})\s*\|\s*\[([^\]]+)\]\(([^)]+)\/\)(.*?)\|\s*([^|]+)\|\s*([^|]+)\|/);
    if (!m) continue;
    const skill = (m[4].match(/`([a-z0-9-]+)`/) || [])[1] || null;
    runs[m[3]] = { date: m[1], skill };
  }
  return runs;
}

// ---- report.md: title, status, summary, limits, sources
function section(md, heading) {
  const lines = md.split("\n");
  const start = lines.findIndex((l) => new RegExp(`^##\\s+${heading}`, "i").test(l));
  if (start < 0) return [];
  const out = [];
  for (let i = start + 1; i < lines.length && !/^##\s/.test(lines[i]); i++) out.push(lines[i]);
  return out;
}
function parseReport(file) {
  const md = read(file);
  if (!md) return null;
  const lines = md.split("\n");
  const title = (lines[0] || "").replace(/^#\s*/, "").trim();
  const status = (title.match(/\b(COMPLETE|PARTIAL|BLOCKED)\b/) || [])[1] || "UNKNOWN";
  let summary = "";
  for (let i = 1; i < lines.length; i++) {
    if (/^##\s/.test(lines[i])) break;
    if (lines[i].trim()) { summary = lines[i].trim(); break; }
  }
  const limitsHeading = md.match(/^##\s+(Limits[^\n]*)/m);
  const limits = limitsHeading
    ? section(md, limitsHeading[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).filter((l) => /^\s*[-*]\s/.test(l)).map((l) => l.replace(/^\s*[-*]\s+/, "").trim())
    : [];
  const sources = section(md, "Sources")
    .filter((l) => /^\s*[-*]\s/.test(l) && /https?:\/\//.test(l))
    .map((l) => {
      const raw = l.match(/https?:\/\/[^\s)>\]]+/)[0];
      // Sentence punctuation after a bare URL is not part of it.
      const url = raw.replace(/[.,:;]+$/, "");
      const label = l.replace(/^\s*[-*]\s+/, "").replace(raw, "").replace(/\[|\]\(\)?/g, "").replace(/:\s+\(/, " (").replace(/\s{2,}/g, " ").replace(/[.,:;\s—-]+$/, "").trim();
      return { label: label || url, url };
    });
  return { title, status, summary, limits, sources };
}

// ---- public references about the attack each rule detects: data/attack-references.json,
// { "<attack>": { note, refs: [{ title, publisher, type, date, url, why }] } }.
// Every run (or run/sub folder) must be mapped here, and every key must exist in the JSON:
// the build throws otherwise, so a new run cannot ship without references.
const ATTACK_OF = {
  "2026-11-16-danfoss-storeview-auth-bypass": "danfoss-storeview",
  "2026-11-17-broadworks-oci-xxe": "broadworks-oci-xxe",
  "2026-11-17-ocip-plugin-rule231": "broadworks-oci-xxe",
  "2026-11-18-e2e-v160-cyberlab-rerun/broadworks": "broadworks-oci-xxe",
  "2026-11-18-e2e-v160-cyberlab-rerun/danfoss": "danfoss-storeview",
  "2026-11-18-snort-to-mmt-httpbrowser-ua": "httpbrowser-ua",
  "2026-11-18-suricata-ftp-bruteforce": "ftp-bruteforce",
  "2026-11-18-suricata-to-mmt-et-crimscanner-ua": "crimscanner-ua",
};
const REF_GROUP = { advisory: 0, cve: 0, cert: 0, kev: 0, research: 1, news: 1, mitre: 2, "rule-doc": 2 };
const normUrl = (u) => u.replace(/\/+$/, "");
const attackRefs = JSON.parse(read(refsFile) || "null");
if (!attackRefs) throw new Error(`missing ${path.relative(site, refsFile)}`);

// Curated refs (advisory/cve/cert/kev, then research/news, then mitre/rule-doc; newest first within
// a group, undated last), then each report Source whose URL the curated list lacks, as type "source".
function referencesFor(folder, sources) {
  const key = ATTACK_OF[folder];
  if (!key) throw new Error(`build-catalog: no attack mapping for run "${folder}". Add it to ATTACK_OF in scripts/build-catalog.mjs.`);
  const entry = attackRefs[key];
  if (!entry || !Array.isArray(entry.refs) || !entry.refs.length || !entry.note) throw new Error(`build-catalog: attack "${key}" (run "${folder}") has no refs or note in ${path.relative(site, refsFile)}.`);
  for (const r of entry.refs) if (!(r.type in REF_GROUP)) throw new Error(`build-catalog: unknown reference type "${r.type}" in "${key}".`);
  const curated = entry.refs
    .map((r, i) => ({ ...r, i }))
    .sort((a, b) => REF_GROUP[a.type] - REF_GROUP[b.type] || (a.date && b.date ? b.date.localeCompare(a.date) : a.date ? -1 : b.date ? 1 : a.i - b.i))
    .map(({ title, publisher, type, date, url, why }) => ({ title, publisher, type, date: date ?? null, url, why }));
  const seen = new Set(curated.map((r) => normUrl(r.url)));
  const extra = sources.filter((s) => !seen.has(normUrl(s.url)) && seen.add(normUrl(s.url))).map((s) => ({ title: s.label, publisher: null, type: "source", date: null, url: s.url, why: null }));
  return { references: [...curated, ...extra], referencesNote: entry.note };
}

// ---- rule parsing
function parseMmt(text) {
  const prop = text.match(/<property\b[^>]*>/s)?.[0] || "";
  const attr = (n) => (prop.match(new RegExp(`\\b${n}="([^"]*)"`)) || [])[1] || "";
  const exprs = [...text.matchAll(/boolean_expression="([^"]*)"/g)].map((m) => m[1]);
  const attrs = new Set();
  // Strip quoted literals ('/xml.cgi') first so only protocol.attribute references remain.
  for (const e of exprs) for (const m of e.replace(/'[^']*'/g, "").matchAll(/(?<![#\w.])([A-Za-z][A-Za-z0-9_]*)\.([a-z][a-z0-9_]*)\b/g)) attrs.add(`${m[1]}.${m[2]}`);
  const protocols = [...new Set([...attrs].map((a) => a.split(".")[0].toLowerCase()))];
  return {
    ruleId: attr("property_id"),
    title: attr("description").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"'),
    kind: attr("type_property"),
    attributes: [...attrs].sort(),
    protocols,
  };
}
function parseSig(text) {
  const line = text.split("\n").find((l) => /^\s*(alert|drop|pass|reject)\b/.test(l)) || "";
  const opt = (n) => (line.match(new RegExp(`\\b${n}\\s*:\\s*"?([^";]*)"?;`)) || [])[1]?.trim() || "";
  const proto = (line.match(/^\s*\w+\s+([a-z0-9-]+)/) || [])[1] || "";
  const keywords = [...new Set([...line.matchAll(/[;(]\s*([a-z_][a-z0-9_.]*)\s*(?=[:;])/g)].map((m) => m[1]))].filter(
    (k) => !["msg", "sid", "rev", "gid", "classtype", "metadata", "reference"].includes(k),
  );
  const service = opt("service");
  return {
    ruleId: opt("sid"),
    title: opt("msg"),
    kind: opt("classtype"),
    attributes: keywords,
    protocols: [...new Set([proto, ...(service ? [service] : [])].filter(Boolean))],
  };
}
function engineOf(file, runSkill) {
  if (file.endsWith(".xml")) return "mmt-security";
  if (/snort/i.test(file)) return "snort";
  if (/suricata/i.test(file)) return "suricata";
  if (runSkill?.startsWith("snort")) return "snort";
  return "suricata";
}

// ---- publish a repo file into public/rules/ (rule files and licence notices only)
function publish(abs) {
  const sitePath = rel(abs).replace(/^examples\//, "");
  fs.mkdirSync(path.dirname(path.join(outFiles, sitePath)), { recursive: true });
  fs.copyFileSync(abs, path.join(outFiles, sitePath));
  return `rules/${sitePath}`;
}

// ---- licence: a NOTICE.md + LICENSE-*.txt in the rules dir marks third-party rules and their derivatives
function licenceOf(rulesDir) {
  const lic = fs.readdirSync(rulesDir).find((f) => /^LICENSE-.*\.txt$/.test(f));
  if (!lic || !fs.existsSync(path.join(rulesDir, "NOTICE.md"))) {
    return { name: "Apache-2.0", url: publish(path.join(repo, "LICENSE")).replace(/^rules\/\.\.\//, "rules/"), files: [] };
  }
  const name = /GPL-2/.test(lic) ? "GPL-2.0 (Snort 3 Community Ruleset)" : /BSD/.test(lic) ? "BSD (Emerging Threats Open)" : lic;
  return { name, url: `rules/${rel(path.join(rulesDir, "NOTICE.md")).replace(/^examples\//, "")}`, files: ["NOTICE.md", lic] };
}

function main() {
  const table = readRunTable();
  const rules = [];
  fs.rmSync(outFiles, { recursive: true, force: true });

  for (const run of fs.readdirSync(examples).sort()) {
    const runDir = path.join(examples, run);
    if (!fs.statSync(runDir).isDirectory()) continue;
    const meta = table[run] || { date: run.slice(0, 10), skill: null };
    const ruleDirs = [];
    if (fs.existsSync(path.join(runDir, "rules"))) ruleDirs.push(runDir);
    for (const sub of fs.readdirSync(runDir)) {
      const d = path.join(runDir, sub);
      if (fs.statSync(d).isDirectory() && fs.existsSync(path.join(d, "rules"))) ruleDirs.push(d);
    }

    for (const dir of ruleDirs) {
      const report = parseReport(path.join(dir, "report.md"));
      const runReadme = read(path.join(runDir, "README.md")) + read(path.join(dir, "report.md"));
      // Skill: named in examples/README.md, else the skill the run's README/report names most often.
      let skill = meta.skill;
      if (!skill) {
        const counts = SKILLS.map((s) => [s, (runReadme.match(new RegExp(`\\b${s}\\b`, "g")) || []).length]).sort((a, b) => b[1] - a[1]);
        skill = counts[0][1] > 0 ? counts[0][0] : null;
      }
      // Runs that predate the skill names in their README: an mmt-security run tested with
      // test_rule.sh (an mmt-rule-generator script) and no converter was made by mmt-rule-generator.
      if (!skill && /test_rule\.sh/.test(runReadme) && fs.readdirSync(path.join(dir, "rules")).some((f) => f.endsWith(".xml"))) skill = "mmt-rule-generator";
      const rulesDir = path.join(dir, "rules");
      const licence = licenceOf(rulesDir);
      // A rule file the run's README or report says is kept "for comparison" (or superseded) is not
      // the run's rule: the report's status and checks belong to the rule that replaced it.
      const docLines = runReadme.split("\n");
      const comparisonOnly = (f) => {
        const name = new RegExp(`(?<![\\w.-])${f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w.-])`);
        return docLines.some((l) => name.test(l) && /\b(for comparison|superseded)\b/i.test(l));
      };
      const all = fs.readdirSync(rulesDir).filter((f) => /\.(xml|rules)$/.test(f)).sort();
      const files = all.filter((f) => !comparisonOnly(f));
      for (const f of all) if (!files.includes(f)) console.log(`  skipped  ${rel(path.join(rulesDir, f))} (kept for comparison, not the run's rule)`);
      const converter = skill === "snort-to-mmt-rule" || skill === "suricata-to-mmt-rule";

      for (const file of files) {
        const abs = path.join(rulesDir, file);
        const text = read(abs);
        const engine = engineOf(file, skill);
        const parsed = engine === "mmt-security" ? parseMmt(text) : parseSig(text);
        const role = converter ? (engine === "mmt-security" ? "converted" : "source") : "generated";
        const download = publish(abs);
        const sitePath = download.replace(/^rules\//, "");
        for (const lf of licence.files) fs.copyFileSync(path.join(rulesDir, lf), path.join(path.dirname(path.join(outFiles, sitePath)), lf));

        const cves = [...new Set([...(text + (report?.title || "")).matchAll(/CVE-\d{4}-\d{4,}/g)].map((m) => m[0]))];
        // A rule that reads attributes of the ocip protocol needs the run's MMT-DPI plugin (sent on request).
        const plugin = parsed.protocols.includes("ocip") && fs.existsSync(path.join(dir, "plugin")) ? { name: "ocip" } : null;

        rules.push({
          slug: rel(abs).replace(/^examples\//, "").replace(/\.(xml|rules)$/, "").replace(/[^a-zA-Z0-9]+/g, "-").toLowerCase(),
          file,
          engine,
          role,
          ...parsed,
          cves,
          plugin,
          skill,
          run: { folder: run, sub: dir === runDir ? null : path.basename(dir), date: meta.date },
          status: report?.status || "UNKNOWN",
          report: report && { summary: report.summary, limits: report.limits },
          ...referencesFor(dir === runDir ? run : `${run}/${path.basename(dir)}`, report?.sources ?? []),
          licence: { name: licence.name, url: licence.url },
          text,
          bytes: Buffer.byteLength(text),
          download,
        });
      }
    }
  }

  // Link each converted rule to its source rule from the same run, and back.
  for (const r of rules) {
    if (r.role === "source" || r.role === "converted") {
      const twin = rules.find((o) => o !== r && o.run.folder === r.run.folder && o.run.sub === r.run.sub && o.role === (r.role === "source" ? "converted" : "source"));
      r.twin = twin ? twin.slug : null;
    }
  }

  fs.mkdirSync(path.dirname(outJson), { recursive: true });
  fs.writeFileSync(outJson, JSON.stringify({ generatedFrom: "examples/", count: rules.length, rules }, null, 2));
  console.log(`catalog: ${rules.length} rules from ${new Set(rules.map((r) => r.run.folder)).size} runs -> ${path.relative(site, outJson)}`);
  for (const r of rules) console.log(`  ${r.status.padEnd(8)} ${r.engine.padEnd(12)} ${String(r.ruleId).padEnd(8)} ${r.role.padEnd(9)} ${r.skill || "-"}  examples/${r.download.replace(/^rules\//, "")}`);
}

main();
