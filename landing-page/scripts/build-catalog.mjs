#!/usr/bin/env node
// Build the rule catalog from the repo's example runs.
//
// Reads  ../examples/<run>/rules/*.{xml,rules} and ../examples/<run>/<sub>/rules/*
// Writes src/generated/catalog.json  (metadata + rule text, imported by the catalog page)
//        public/rules/<path>          (a copy of each rule file and its licence files, for download)
//
// Every field comes from a file in the repo: the rule itself, the run's report.md (summary, limits,
// sources), examples/README.md's run table, the cyberlab lab that tested it (mechanism.md and
// mission.md: how the attack happens, its standards and method), or the files next to them.
// Nothing is typed by hand.
// Only the rule files and their licence notices are copied to the site: traces, reports, logs and
// provenance files stay in the repo's examples/ folder, and each rule links to its run folder there.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const site = path.resolve(here, "..");
const repo = path.resolve(site, "..");
const examples = path.join(repo, "examples");
// Each rule links to its run folder on GitHub, where the traces, report, logs and provenance are.
const EXAMPLES_URL = "https://github.com/montimage-projects/security-rule-generator/tree/main/examples";
const outJson = path.join(site, "src/generated/catalog.json");
const outFiles = path.join(site, "public/rules");
const refsFile = path.join(site, "data/attack-references.json");

const rel = (abs) => path.relative(repo, abs).split(path.sep).join("/");
const read = (p) => (fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "");
const SKILLS = ["mmt-rule-generator", "snort-rule-generator", "suricata-rule-generator", "suricata-to-mmt-rule", "snort-to-mmt-rule", "mmt-rule-review"];
// A review run (mmt-rule-review) publishes a reviewed rule: a fix of an existing rule, or, when the
// review ends WONT_FIX, the existing rule unchanged.
const REVIEW_SKILL = "mmt-rule-review";
const REVIEW_STATUS = ["COMPLETE", "PARTIAL", "WONT_FIX"];
const STATUS = /\b(COMPLETE|PARTIAL|BLOCKED|WONT_FIX)\b/;

// ---- examples/README.md run table: | Date | [Title](folder/) — `skill` | Result | Rule |
function readRunTable() {
  const runs = {};
  for (const line of read(path.join(examples, "README.md")).split("\n")) {
    const m = line.match(/^\|\s*(\d{4}-\d{2}-\d{2})\s*\|\s*\[([^\]]+)\]\(([^)]+)\/\)(.*?)\|\s*([^|]+)\|\s*([^|]+)\|/);
    if (!m) continue;
    const skill = (m[4].match(/`([a-z0-9-]+)`/) || [])[1] || null;
    runs[m[3]] = { date: m[1], skill, status: m[5].trim() };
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
// Bullets of a section as items. A top-level "- " bullet takes its indented continuation lines.
// Nested "  - " bullets belong to their parent: under a label-only parent ("**Known misses:**")
// each becomes its own item, prefixed with the label; otherwise they are joined into the parent.
function bullets(lines) {
  const items = [];
  for (const l of lines) {
    const top = l.match(/^[-*]\s+(.*)$/);
    const sub = l.match(/^\s{2,}[-*]\s+(.*)$/);
    if (top) items.push({ text: top[1].trim(), children: [] });
    else if (sub && items.length) items[items.length - 1].children.push(sub[1].trim());
    else if (/^\s+\S/.test(l) && items.length) {
      const it = items[items.length - 1];
      if (it.children.length) it.children[it.children.length - 1] += " " + l.trim();
      else it.text += " " + l.trim();
    }
  }
  return items.flatMap(({ text, children }) => {
    if (!children.length) return [text];
    const label = text.match(/^\*\*([^*]+)\*\*$/)?.[1].trim();
    return label ? children.map((c) => `**${label}** ${c}`) : [`${text} ${children.join(" ")}`];
  });
}

function parseReport(file) {
  const md = read(file);
  if (!md) return null;
  const lines = md.split("\n");
  const title = (lines[0] || "").replace(/^#\s*/, "").trim();
  // Summary: the whole first paragraph after the title (hard-wrapped lines joined).
  const para = [];
  for (let i = 1; i < lines.length && !/^##\s/.test(lines[i]); i++) {
    if (lines[i].trim()) para.push(lines[i].trim());
    else if (para.length) break;
  }
  const status = (title.match(STATUS) || para.join(" ").match(STATUS) || [])[1] || null;
  const summary = para.join(" ");
  const limitsHeading = md.match(/^##\s+(Limits[^\n]*)/m);
  const limits = limitsHeading ? bullets(section(md, limitsHeading[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))) : [];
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

// ---- Known limits: the site lists only limits about the RULE's detection behaviour (misses,
// false positives, protocol/port/version scope, evasion, deployment prerequisites). A limit about
// how the example run went is experiment detail, kept in the run folder, and is dropped when it matches
// one of these patterns (tested on the limit's text, case-insensitive). The build log lists every drop.
const RUN_DETAIL = [
  [/^not a skill-following run/i, "who ran the workflow"],
  [/^PR step skipped/i, "PR step"],
  [/^tooling:/i, "local tooling"],
  [/^pre-existing repo state/i, "repo state"],
  [/subagent|safeguard|\badvisor\b|req_[0-9A-Za-z]{10,}/i, "agent and API errors"],
  [/understanding (is )?unconfirmed|^unattended run/i, "human review"],
  [/^lab authoring|compose project|hand-off rated|^the lab's victim image is built locally/i, "lab set-up and teardown"],
  [/^header comment edited after/i, "file history"],
  [/^rule id \d+ was chosen/i, "id choice"],
  [/^regenerating `?mmt_dpi\.h/i, "build of the run's checkout"],
  [/^protocol name is `?OCIP/i, "rule-authoring note"],
  [/is an attribute beyond the DPI request/i, "DPI request scope"],
  [/^scope added beyond the user's design/i, "design log"],
  [/^licence\./i, "licence (shown in its own field)"],
  [/^the benign pcap is not in/i, "test-suite registration"],
  [/in this capture\b/i, "one capture of the run"],
  // Test evidence: what the run's traffic and victim were, not what the rule detects.
  [/^synthetic (evidence|traffic)|^crafted traffic only|^victim\.|^the victim is|^no real broadworks|^one server\.|^one rule(, | replayed)/i, "test evidence"],
  [/cyberlab ran|isolation was Docker/i, "lab environment"],
];
// Run and experiment references inside a KEPT summary or limit (test-case and probe ids, the run's
// user and process, lab-only clauses) are scrubbed without changing what the text says about the rule.
// [pattern, replacement], applied in order; tidy() then fixes the spacing and punctuation left behind.
const SCRUB = [
  [/\*\*Known misses:\*\* \*\*Not tested, expected misses:\*\*/g, "**Expected misses (not tested):**"],
  [/\*\*WORKAROUND \(status capped at PARTIAL\):\*\*/g, "**Workaround:**"],
  [/\*\*ASSUMED \(user\):\*\*/g, "**ASSUMED:**"],
  [/\*\*Assumed \(questions\.md Q\d+\):\*\*/g, "**Assumed:**"],
  [/ ?The user accepted this in advance\./g, ""],
  [/That branch was kept per the user's design; the decoded/g, "The decoded"],
  [/; see the DPI request/g, ""],
  [/ \(no trace was generated for these\)/g, ""],
  // A run test id (V7, A9, FP-1, Q5) in a parenthetical goes with a trailing alert count; other
  // text in the parenthetical stays: "(A21, no DOCTYPE)" -> "(no DOCTYPE)", "(A19, observed 0 alerts)" -> "".
  [/\s*\((?:probe )?(?:[AV]\d+[a-z]?|FP-\d+|Q\d+)(?:[,:;]\s*([^)]*))?\)/g, (_, rest) => (!rest || /^(observed )?\d+ alerts?$/.test(rest.trim()) ? "" : ` (${rest.trim()})`)],
  [/\s*\(count \d+\)/g, ""],
  [/ of A\d+\b/g, ""],
  // Lab-only clauses: they report the test set-up, not the rule.
  [/; the lab's requests were each sent in one segment/g, ""],
  [/ ?Both saw the lab's port-80 traffic as HTTP\./g, ""],
  [/ ?The lab's requests were each sent in one segment, so this divergence was not exercised\./g, ""],
  [/ \(not seen on this server\)/g, ""],
  [/The lab's \d+ attempts take about \d+ s; a slow/g, "A slow"],
  // Summaries: how the run was done and what its checks printed. A sentence only about the run goes
  // whole; in a sentence that also says what the rule detects, only the run clause goes.
  [/, accepted by the user\)/g, ")"],
  [/ and every attack pcap is crafted\./g, "."],
  [/ ?Every attack pcap is crafted\./g, ""],
  [/, built with plugin_generator's dev branch \([^)]*\)\./g, "."],
  [/, last run under valgrind; no regression\./g, "."],
  [/ ?On the lab capture it raised [^.]*\./g, ""],
  [/ ?It raised 0 alerts on four benign HTTP pcaps\./g, ""],
  [/, so the rule relies on an accepted payload-scan WORKAROUND, and the evidence comes from a mock OCI server, not real BroadWorks\./g, ", so the rule relies on a payload-scan workaround."],
  [/On the same cyberlab lab capture, the original/g, "The original"],
  [/On cyberlab lab captures of a real ProFTPD server, it raises/g, "It raises"],
  [/ \(`(?:verify_conversion|test_rule)\.sh` → `RESULT PASS`\)/g, ""],
];
const tidy = (t) => t.replace(/\(\s*\)/g, "").replace(/\s{2,}/g, " ").replace(/\s+([.,;:])/g, "$1").replace(/;\./g, ".").trim();
const scrub = (t) => tidy(SCRUB.reduce((acc, [re, to]) => acc.replace(re, to), t));

const isRunDetail = (l) => RUN_DETAIL.find(([re]) => re.test(l.replace(/\*\*/g, "")));

// Detection limits stated inside a dropped run-detail item, picked verbatim (checked against the
// report, so nothing here is invented): data/limits-override.json { "<run or run/sub>": { add: [...] } }.
const limitsOverride = JSON.parse(read(path.join(site, "data/limits-override.json")) || "{}");
const droppedLog = [];
function detectionLimits(folder, limits, reportText) {
  const kept = [];
  for (const l of limits) {
    const hit = isRunDetail(l);
    if (hit) droppedLog.push(`  dropped limit (${hit[1]}) ${folder}: ${l.slice(0, 100)}`);
    else kept.push(scrub(l));
  }
  for (const add of limitsOverride[folder]?.add ?? []) {
    if (!reportText.replace(/\s+/g, " ").includes(add.replace(/[.]$/, ""))) throw new Error(`build-catalog: limits-override for "${folder}" is not verbatim in its report: ${add}`);
    kept.push(scrub(add));
  }
  return kept;
}

// ---- Known limits, grouped for reading. Each kept limit (after SCRUB) is classified by its label
// into a fixed set of groups, the group label is taken off the text, and an item's own lead phrase
// ("HTTPS", "Per packet vs stream") is kept as `lead`. Wording is otherwise unchanged. A list of
// misses or false positives in one sentence ("A; B; C") becomes one item per part only when every
// part is a single clause; otherwise it stays whole. The build asserts no limit text is lost.
const LIMIT_GROUPS = ["Assumptions", "Workarounds", "Known misses", "False positives", "Scope and deployment"];
// [label pattern, group, keep the label as the item's lead?, mark the item "not tested"?]
const LIMIT_LABELS = [
  [/^(assumption|assumed)$/i, "Assumptions", false],
  [/^workaround$/i, "Workarounds", false],
  [/^(known misses|missed)$/i, "Known misses", false],
  [/^expected misses \(not tested\)$/i, "Known misses", false, true],
  [/^(expected false positives?|known false positives?|possible fps)$/i, "False positives", false],
  [/^intentional alert$/i, "False positives", true],
];
function groupLimits(limits, where) {
  const groups = Object.fromEntries(LIMIT_GROUPS.map((g) => [g, []]));
  let parts = 0;
  limits.forEach((l) => {
    // A leading bold label ("**HTTPS:** …", "**Per packet vs stream.** …") or a plain list label ("Missed: …").
    const m = l.match(/^\*\*([^*]+?)\*\*\s*/) || l.match(/^(ASSUMED|Missed|Possible FPs):\s+/);
    const label = m ? m[1].replace(/[:.]\s*$/, "").trim() : null;
    let text = m ? l.slice(m[0].length) : l;
    const hit = label && LIMIT_LABELS.find(([re]) => re.test(label));
    const group = hit ? hit[1] : "Scope and deployment";
    let lead = hit ? (hit[2] ? label : undefined) : label ?? undefined;
    const notTested = hit?.[3] || undefined;
    // Under a group label, a short sub-label ("TLS: …", "SOAP decoder: …") becomes the item's lead.
    if (hit && !lead) {
      const sub = text.match(/^([A-Z][A-Za-z0-9 -]{1,30}):\s+/);
      if (sub) { lead = sub[1]; text = text.slice(sub[0].length); }
    }
    let pieces = [text];
    if (group === "Known misses" || group === "False positives") {
      const split = text.replace(/\.$/, "").split("; ");
      const oneClause = (p) => p.length >= 12 && !/\.\s/.test(p) && (p.match(/`/g) || []).length % 2 === 0;
      if (split.length > 1 && split.every(oneClause)) pieces = split;
    }
    for (const t of pieces) groups[group].push({ ...(lead && { lead }), text: t, ...(notTested && { notTested }) });
    parts += pieces.length;
    // No text lost: the pieces rebuild the limit, with its label.
    const rebuilt = pieces.length > 1 ? pieces.join("; ") + (text.endsWith(".") ? "." : "") : pieces[0];
    if (rebuilt !== text) throw new Error(`build-catalog: regrouping changed a limit of ${where}: ${l}`);
  });
  const out = LIMIT_GROUPS.filter((g) => groups[g].length).map((label) => ({ label, items: groups[label] }));
  const items = out.reduce((n, g) => n + g.items.length, 0);
  if (items !== parts) throw new Error(`build-catalog: ${where}: ${items} grouped items for ${parts} limit parts`);
  limitCounts.push(`  limits ${where}: ${limits.length} kept -> ${items} grouped items in ${out.length} groups`);
  return out;
}
const limitCounts = [];

// ---- trace guard: the site never serves a capture. The build throws if public/rules holds a
// .pcap/.pcapng/.cap file, or if a catalog value that is a path or URL (no spaces, so prose such
// as "0 alerts on 5 benign pcaps" is fine) points at one. scripts/check-dist.mjs checks the bundle.
const TRACE_FILE = /\.(pcap|pcapng|cap)$/i;
function guardTraces({ rules, mechanisms }) {
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  const files = walk(outFiles).filter((f) => TRACE_FILE.test(f));
  const links = [];
  const visit = (v) => {
    if (typeof v === "string") { if (!/\s/.test(v) && TRACE_FILE.test(v)) links.push(v); }
    else if (v && typeof v === "object") Object.values(v).forEach(visit);
  };
  visit(rules);
  visit(mechanisms);
  // A lab's mechanism is prose, diagrams and code: any capture file name in it, even inside a
  // longer string (a Mermaid "subgraph attack.pcap"), would be published.
  const named = (v, where) => {
    if (typeof v === "string") { for (const m of v.matchAll(/\b[\w.-]+\.(?:pcapng|pcap|cap)\b/gi)) links.push(where + ": " + m[0]); }
    else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) named(x, where + "." + k);
  };
  named(mechanisms, "mechanisms");
  if (files.length || links.length) throw new Error(`build-catalog: a trace would be published:\n  ${[...files.map((f) => path.relative(site, f)), ...links].join("\n  ")}`);
}

// ---- leak guard: run-log and process strings that must never reach the site. One list; the
// build throws if catalog.json matches any of them. The 17-hex id is word-bounded, so a longer hex
// string does not match it.
// The last four are shapes of private test data, the same ones skills/mmt-rule-review/scripts/
// check_bundle.sh scans a bundle for: a 64-hex digest (a capture checksum), a lab-run id (8-digit
// date, then dash-separated words), an absolute path below a user home or the private temp root,
// and a path below a container's capture mount. A path counts only where it starts, so the same
// words inside a URL or a relative path do not match.
const PATH_START = "(?<![A-Za-z0-9._~-])";
const LEAKS = [
  /req_[0-9A-Za-z]{10,}/, /\b[a-f0-9]{17}\b/, /subagent/i, /\badvisor\b/i, /safeguard/i, /pre-existing repo state/i, /compose project/i, /\(([AV]\d+|FP-\d+|Q\d+)[^)]*\)/, /questions\.md/, /check\/pcap\//, /check\/lab\//, /verify_conversion/,
  /(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])/,
  /(?<![A-Za-z0-9])20\d{6}-[a-z0-9]+-[a-z0-9]+/,
  new RegExp(`${PATH_START}/(Users|home|private/tmp)/`),
  new RegExp(`${PATH_START}/data/`),
];
function guardLeaks(json) {
  const found = LEAKS.map((re) => json.match(re)?.[0] && `${re} -> "${json.match(re)[0]}"`).filter(Boolean);
  if (found.length) throw new Error(`build-catalog: catalog.json would publish run detail:\n  ${found.join("\n  ")}`);
}

// ---- public references about the attack each rule detects: data/attack-references.json,
// { "<attack>": { note, tags: [{ label, aliases }], refs: [{ title, publisher, type, date, url, why }] } }.
// MITRE pages share the type "mitre": ATT&CK techniques and CAPEC attack patterns
// (https://capec.mitre.org/data/definitions/<n>.html) alike.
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
  "2026-11-19-phpaftershell": "phpaftershell",
  "2026-11-19-tii-ssrc-23": "tii-ssrc-23",
  "2026-11-19-tii-ssrc-23/mmt-rules": "tii-ssrc-23",
  "2026-11-19-tii-ssrc-23/rules-suricata": "tii-ssrc-23",
  "2026-11-20-cisco-expressway-cve-2026-76466": "cisco-expressway-erlang-rce",
  "2026-11-20-cisco-expressway-cve-2026-76466/rules-snort": "cisco-expressway-erlang-rce",
  "2026-11-20-cisco-expressway-cve-2026-76466/rules-suricata": "cisco-expressway-erlang-rce",
  "2026-11-24-review-rule1-ssh-bruteforce": "ssh-bruteforce",
  "2026-11-24-review-rule44-tcp-ack-scan": "tcp-ack-scan",
  "2026-11-24-review-rule56-syn-flood": "tcp-syn-flood",
  "2026-11-24-review-rule77-log4shell-fn": "log4shell",
  "2026-11-25-review-rule214-a-abort-fp": "dicom-a-abort",
  "2026-11-25-review-rule229-pdv-pdu-mismatch-fp": "dicom-pdu-length",
  "2026-11-25-review-rule25-frag-ipid0-fn": "ip-fragment-overlap",
  "2026-11-25-review-rule40-syn-scan-fn": "tcp-syn-scan",
  "2026-11-25-review-rule313-fin-scan-fp": "tcp-fin-scan",
  "2026-11-25-review-rule309-http-flood-fp": "http-request-flood",
  "2026-11-26-secrulegen-ftp-password-guessing": "ftp-bruteforce",
  "2026-12-02-kitsune": "kitsune",
  "2026-12-02-kitsune/mmt-rules": "kitsune",
  "2026-12-02-kitsune/rules-suricata": "kitsune",
  "2026-12-02-attack-us26": "attack-us26",
  "2026-12-02-attack-us26/mmt-rules": "attack-us26",
  "2026-12-02-attack-us26/rules-suricata": "attack-us26",
  "2026-12-03-cic-ids2017": "cic-ids2017",
  "2026-12-03-cic-ids2017/mmt-rules": "cic-ids2017",
  "2026-12-03-cic-ids2017/rules-suricata": "cic-ids2017",
  "2026-12-04-learn-then-detect": "learn-then-detect",
  "2026-12-04-learn-then-detect/mmt-rules": "learn-then-detect",
  "2026-12-04-host-tagging": "host-tagging",
  "2026-12-04-host-tagging/mmt-rules": "host-tagging",
  "2026-12-04-host-tagging/rules-suricata": "host-tagging",
};
// Run folders whose rules dir holds no catalog rule. Each needs a reason; the build logs every skip
// and throws when a key names no folder in examples/, so the list cannot go stale silently.
const NOT_IN_CATALOG = {
  "2026-11-30-engine-counters-multiplicity": "engine experiment: rules 901-903 probe counters and alert multiplicity, they are not detection rules",
  "2026-11-30-secrulegen-local-model-vllm": "secrulegen local-model run: its rule 230 duplicates stock rule 77 and is not proposed for merge",
  "2026-12-05-attack-us26-batch2": "US26 batch 2: rules written and lab-tested but not yet scored on the dataset (104 of its 110 pcaps are unpublished); catalog them once scored",
  "2026-12-06-attack-us26-batch3-rerun": "US26 batch-3 re-run with the improved skills: lab-tested, not scored on the dataset; catalog once scored",
  "2026-12-06-attack-us26-batch3": "US26 batch 3: rules written and lab-tested but not yet scored on the dataset (104 of its 110 pcaps are unpublished); catalog them once scored",
  "2026-12-06-engine-limits-us26": "engine-limit measurements (#134): US26 batch-3 fallback rules copied with local sids as the tested excerpts of the Snort and Suricata feasibility docs, not new detection rules",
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
  // Attack-type tags (display labels) and their search aliases: the curated vocabulary lives only in the data file.
  if (!Array.isArray(entry.tags) || !entry.tags.length || entry.tags.some((t) => !t.label || !Array.isArray(t.aliases))) throw new Error(`build-catalog: attack "${key}" (run "${folder}") has no tags in ${path.relative(site, refsFile)}.`);
  for (const r of entry.refs) if (!(r.type in REF_GROUP)) throw new Error(`build-catalog: unknown reference type "${r.type}" in "${key}".`);
  const curated = entry.refs
    .map((r, i) => ({ ...r, i }))
    .sort((a, b) => REF_GROUP[a.type] - REF_GROUP[b.type] || (a.date && b.date ? b.date.localeCompare(a.date) : a.date ? -1 : b.date ? 1 : a.i - b.i))
    .map(({ title, publisher, type, date, url, why }) => ({ title, publisher, type, date: date ?? null, url, why }));
  const seen = new Set(curated.map((r) => normUrl(r.url)));
  const extra = sources.filter((s) => !seen.has(normUrl(s.url)) && seen.add(normUrl(s.url))).map((s) => ({ title: s.label, publisher: null, type: "source", date: null, url: s.url, why: null }));
  return { references: [...curated, ...extra], referencesNote: entry.note, tags: entry.tags.map((t) => t.label), tagAliases: entry.tags.flatMap((t) => t.aliases) };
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
// A file can hold more than one rule (a Suricata flowint helper before the rule it feeds). The
// catalog entry describes the rule whose sid is the file name's numeric prefix, else the first
// rule that alerts (no noalert), else the first rule.
function parseSig(text, file = "") {
  const ruleLines = text.split("\n").filter((l) => /^\s*(alert|drop|pass|reject)\b/.test(l));
  const sidOf = (l) => (l.match(/\bsid\s*:\s*(\d+)\s*;/) || [])[1];
  const prefix = (file.match(/^(\d+)\./) || [])[1];
  const line =
    (prefix && ruleLines.find((l) => sidOf(l) === prefix)) || ruleLines.find((l) => !/\bnoalert\s*;/.test(l)) || ruleLines[0] || "";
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
function engineOf(file, runSkill, dirHint) {
  if (file.endsWith(".xml")) return "mmt-security";
  if (/snort/i.test(file)) return "snort";
  if (/suricata/i.test(file)) return "suricata";
  if (dirHint) return dirHint;
  if (runSkill?.startsWith("snort")) return "snort";
  if (runSkill?.startsWith("suricata")) return "suricata";
  return "suricata";
}

// ---- publish a repo file into public/rules/ (rule files and licence notices only)
function publish(abs) {
  const sitePath = rel(abs).replace(/^examples\//, "");
  fs.mkdirSync(path.dirname(path.join(outFiles, sitePath)), { recursive: true });
  fs.copyFileSync(abs, path.join(outFiles, sitePath));
  return `rules/${sitePath}`;
}

// ---- published rule files: comment lines that point at the run's test evidence (pcaps, check/pcap/,
// check/lab/, verify_conversion, evidence, provenance, lab or trace generation) are stripped from the
// copy in public/rules and from the text the Rule file tab shows. Rule logic is never touched, and
// the repo copy in examples/ stays as it is.
const EVIDENCE_LINE = /\.pcap\b|check\/pcap\/|check\/lab\/|verify_conversion|\bevidence\b|provenance|gen_pcaps|\blab capture\b|\btrace\b/i;
const XML_COMMENT = /<!--[\s\S]*?-->/g;
function stripEvidence(text, isXml) {
  const lines = text.split("\n");
  const out = [];
  const removed = [];
  if (!isXml) {
    for (const l of lines) (/^\s*#/.test(l) && EVIDENCE_LINE.test(l) ? removed : out).push(l);
  } else {
    // Inside an XML comment, an entry is a line plus the lines that continue its sentence (they start
    // in lower case or with a backtick). An entry with an evidence line goes whole; the comment's
    // opening line is never removed, and a removed line that closes the comment leaves its "-->".
    let inComment = false;
    let dropping = false;
    for (const l of lines) {
      const opens = !inComment && l.includes("<!--");
      if (opens) inComment = true;
      if (!inComment || opens) {
        out.push(l);
        dropping = false;
      } else {
        const t = l.trim();
        const continues = t !== "" && /^[a-z`]/.test(t);
        if (!continues) dropping = EVIDENCE_LINE.test(l);
        if (dropping && t !== "" && t !== "-->") {
          removed.push(l);
          if (l.includes("-->")) out.push(l.match(/^\s*/)[0] + "-->");
        } else out.push(l);
        if (t === "") dropping = false;
      }
      if (inComment && l.includes("-->")) {
        inComment = false;
        dropping = false;
      }
    }
  }
  const stripped = out.join("\n");
  // The rule logic must be byte-identical, and the XML comments must still be balanced.
  const logic = (t) => (isXml ? t.replace(XML_COMMENT, "") : t.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n"));
  if (logic(stripped) !== logic(text)) throw new Error("build-catalog: stripping evidence comments changed rule logic");
  if (isXml) {
    const opens = (stripped.match(/<!--/g) || []).length;
    const closes = (stripped.match(/-->/g) || []).length;
    const inner = [...stripped.matchAll(XML_COMMENT)].map((m) => m[0].slice(4, -3));
    if (opens !== closes || inner.some((c) => c.includes("--") || c.includes("<!--"))) throw new Error("build-catalog: stripped XML comments are not well-formed");
    const tags = (t) => t.replace(XML_COMMENT, "").replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, "").match(/<\/?[A-Za-z_][^>]*>/g)?.join("") ?? "";
    if (tags(stripped) !== tags(text)) throw new Error("build-catalog: stripped XML changed the tag sequence");
  }
  return { text: stripped, removed };
}
const strippedLog = {};

// ---- licence: a NOTICE.md + LICENSE-*.txt in the rules dir marks third-party rules and their derivatives
function licenceOf(rulesDir) {
  const lic = fs.readdirSync(rulesDir).find((f) => /^LICENSE-.*\.txt$/.test(f));
  if (!lic || !fs.existsSync(path.join(rulesDir, "NOTICE.md"))) {
    return { name: "Apache-2.0", url: publish(path.join(repo, "LICENSE")).replace(/^rules\/\.\.\//, "rules/"), files: [] };
  }
  const name = /GPL-2/.test(lic) ? "GPL-2.0 (Snort 3 Community Ruleset)" : /BSD/.test(lic) ? "BSD (Emerging Threats Open)" : lic;
  return { name, url: `rules/${rel(path.join(rulesDir, "NOTICE.md")).replace(/^examples\//, "")}`, files: ["NOTICE.md", lic] };
}

// ---- review runs: what a review publishes follows from its report status, checked per run after
// every rule file is written. PARTIAL or COMPLETE: the fixed rule is published, and the original it
// replaces (kept in the bundle, named on a README line with the word "superseded") is not.
// WONT_FIX: the original is published unchanged, so nothing is marked superseded. A review run with
// no published rule, or with a status outside the three, stops the build.
const REVIEW_ORIGINS = ["upstream", "fork", "generated"];
const REVIEW_REPORT_TYPES = ["false_positive", "false_negative"];
function reviewMeta(runDir, folder) {
  const file = path.join(runDir, "feedback.json");
  if (!fs.existsSync(file)) throw new Error(`build-catalog: review run "${folder}" has no feedback.json.`);
  const fb = JSON.parse(read(file));
  // The schema's default (skills/mmt-rule-review/assets/rule-feedback.schema.json): upstream.
  const origin = fb.rule?.origin ?? "upstream";
  if (!REVIEW_ORIGINS.includes(origin)) throw new Error(`build-catalog: review run "${folder}": unknown rule.origin "${origin}" in feedback.json.`);
  const reportType = fb.report?.type;
  if (!REVIEW_REPORT_TYPES.includes(reportType)) throw new Error(`build-catalog: review run "${folder}": unknown report.type "${reportType}" in feedback.json; a review answers ${REVIEW_REPORT_TYPES.join(" or ")}.`);
  return { origin, reportType };
}
function assertReview({ folder, status, published, superseded, rulesDir }) {
  const fail = (m) => {
    throw new Error(`build-catalog: review run "${folder}": ${m}`);
  };
  if (!REVIEW_STATUS.includes(status)) fail(`report.md must state one of ${REVIEW_STATUS.join(", ")}; found "${status}".`);
  if (!published.length) fail("no rule is published. A review run publishes its fixed rule, or the unchanged original when it ends WONT_FIX.");
  for (const r of published) {
    if (r.role !== "reviewed" || r.skill !== REVIEW_SKILL || r.status !== status) fail(`${r.file} is published with role "${r.role}", skill "${r.skill}", status "${r.status}"; expected role "reviewed", skill "${REVIEW_SKILL}", status "${status}".`);
  }
  const ids = published.map((r) => r.ruleId);
  if (new Set(ids).size !== ids.length) fail(`two published rules share a property_id (${published.map((r) => `${r.file}: ${r.ruleId}`).join(", ")}). Name the original on its own README.md line with the word "superseded".`);
  if (status === "WONT_FIX") {
    if (superseded.length) fail(`the status is WONT_FIX, but ${superseded.join(", ")} is marked superseded. A WONT_FIX run publishes the unchanged original.`);
    return;
  }
  if (!superseded.length) fail(`the status is ${status}, but no rule file is marked superseded. Keep the original beside the fixed rule and name it on its own README.md line with the word "superseded".`);
  for (const f of superseded) {
    // The fix replaces the original, so it is published under the original's file name:
    // <id>.<name>.xml beside <id>.<name>.upstream.xml — never a twin like fixed.xml.
    const want = f.replace(/\.upstream\.xml$/, ".xml");
    if (want !== f && !published.some((r) => r.file === want)) fail(`the status is ${status}, but the fixed rule is published as ${published.map((r) => r.file).join(", ")}; it must keep the superseded original's file name: ${want}.`);
    const abs = path.join(rulesDir, f);
    const id = parseMmt(read(abs)).ruleId;
    if (!ids.includes(id)) fail(`superseded ${f} (property_id ${id}) has no published fixed rule with that id.`);
    if (fs.existsSync(path.join(outFiles, rel(abs).replace(/^examples\//, "")))) fail(`superseded ${f} is in public/rules.`);
  }
}

// ---- how the attack happens: the cyberlab lab behind a rule. A cyberlab lab directory holds
// mechanism.md (who is who, how the attack works as Mermaid sequence diagrams, what each trace
// shows, references) and mission.md (Standards: and Method: lines, the documented method the lab
// followed). The rule is matched to one lab of its run, in this order:
//   1. a lab whose folder name the rule's own (unstripped) text names (its Lab:/Evidence: comments);
//   2. a lab whose folder name starts with the rule id (265.port_scan, 1091001.network_service_discovery);
//   3. a lab whose mechanism.md or mission.md names the id after "rule", "sid" or "property";
//   4. the run's only lab.
// Benign-only labs (benign-noise, ftp-benign.proftpd) never explain an attack and are skipped.
// The text is copied as written; trace headings ("## attack.pcap") become "Attack trace" so no
// capture file name is published. A Lab: comment naming a labs/ or cyberlab/ folder the run lacks is logged.
const BLOB_URL = EXAMPLES_URL.replace("/tree/", "/blob/");
const labsCache = {};
function labsOf(run) {
  if (labsCache[run]) return labsCache[run];
  const all = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (!e.isDirectory() || e.name === "node_modules") continue;
      const p = path.join(d, e.name);
      all.push(p);
      walk(p);
    }
  };
  walk(path.join(examples, run));
  return (labsCache[run] = { all, labs: all.filter((d) => fs.existsSync(path.join(d, "mechanism.md")) && !/benign/i.test(path.basename(d))) });
}
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const mechanismLog = [];
function findLab(run, ruleId, original, where) {
  const { all, labs } = labsOf(run);
  for (const m of original.matchAll(/\bLab:[^\n]*?\b(?:labs|cyberlab)\/([\w.-]+)/g)) {
    const name = m[1].replace(/[.,;:]+$/, "");
    // A run can rename its lab when it is copied into the bundle (labs/expressway-erlang -> lab/): logged, not fatal.
    if (!all.some((d) => path.basename(d) === name)) mechanismLog.push("  mechanism warning: " + where + " names lab " + name + ", which is not a folder of run " + run);
  }
  if (!labs.length) return null;
  const named = labs
    .map((d) => ({ d, i: original.search(new RegExp("(?<![\\w.-])" + reEsc(path.basename(d)) + "(?![\\w-])")) }))
    .filter((x) => x.i >= 0)
    .sort((a, b) => a.i - b.i);
  if (named.length) return { dir: named[0].d, how: "named by the rule" };
  const byId = labs.filter((d) => path.basename(d).split(".")[0] === String(ruleId));
  if (byId.length === 1) return { dir: byId[0], how: "folder named by id" };
  const idRe = new RegExp("\\b(?:rules?|sids?|property|properties)\\s+(?:\\d+(?:\\s*\\([^)]*\\))?(?:\\s*,\\s*|\\s+and\\s+|\\s+or\\s+|\\s*/\\s*))*" + reEsc(String(ruleId)) + "(?![\\w-])", "i");
  const mentioned = labs.filter((d) => idRe.test(read(path.join(d, "mechanism.md")) + "\n" + read(path.join(d, "mission.md"))));
  if (mentioned.length) return { dir: mentioned[0], how: "lab names the rule" };
  if (labs.length === 1) return { dir: labs[0], how: "run's only lab" };
  return null;
}
// A trace heading's file name, as words: attack.pcap -> "Attack trace", attack-xss.pcap -> "Attack trace: xss".
function traceLabel(name) {
  const base = name.replace(/\.(pcapng|pcap|cap)$/i, "");
  const m = base.match(/^(attack|benign|lookalike|ioc|probe)(?:[-_.](.+))?$/i);
  if (m) return m[1][0].toUpperCase() + m[1].slice(1).toLowerCase() + " trace" + (m[2] ? ": " + m[2] : "");
  const suffix = base.match(/^(.+?)[-_.](attack|benign)$/i);
  if (suffix) return suffix[2][0].toUpperCase() + suffix[2].slice(1).toLowerCase() + " trace: " + suffix[1];
  return "Trace: " + base;
}
const FENCE = /^\s*```(\w*)/;
// Markdown blocks: paragraph, list, table, mermaid diagram, code.
function mdBlocks(lines) {
  const blocks = [];
  let i = 0;
  while (i < lines.length) {
    const l = lines[i];
    if (!l.trim()) { i++; continue; }
    const fence = l.match(FENCE);
    if (fence) {
      const code = [];
      for (i++; i < lines.length && !FENCE.test(lines[i]); i++) code.push(lines[i]);
      i++;
      blocks.push(fence[1] === "mermaid" ? { type: "mermaid", code: code.join("\n") } : { type: "code", code: code.join("\n") });
      continue;
    }
    if (/^\s*\|/.test(l)) {
      const rows = [];
      for (; i < lines.length && /^\s*\|/.test(lines[i]); i++) {
        if (/^\s*\|[\s:|-]+\|\s*$/.test(lines[i])) continue;
        rows.push(lines[i].trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim()));
      }
      blocks.push({ type: "table", rows });
      continue;
    }
    if (/^\s*([-*]|\d+\.)\s+/.test(l)) {
      const items = [];
      for (; i < lines.length && lines[i].trim() && !FENCE.test(lines[i]); i++) {
        if (/^\s*([-*]|\d+\.)\s+/.test(lines[i])) items.push(lines[i].replace(/^\s*([-*]|\d+\.)\s+/, "").trim());
        else if (items.length) items[items.length - 1] += " " + lines[i].trim();
      }
      blocks.push({ type: "list", items });
      continue;
    }
    const para = [];
    for (; i < lines.length && lines[i].trim() && !FENCE.test(lines[i]) && !/^\s*(\||[-*]\s|\d+\.\s)/.test(lines[i]); i++) para.push(lines[i].trim());
    blocks.push({ type: "p", text: para.join(" ") });
  }
  return blocks;
}
function parseMechanism(md) {
  const lines = md.replace(/\r/g, "").split("\n");
  let title = "";
  const sections = [{ heading: null, lines: [] }];
  let inFence = false;
  for (const l of lines) {
    if (FENCE.test(l)) inFence = !inFence;
    const h1 = !inFence && l.match(/^#\s+(.*)$/);
    const h2 = !inFence && l.match(/^#{2,3}\s+(.*)$/);
    if (h1 && !title) title = h1[1].replace(/^Mechanism:\s*/i, "").trim();
    else if (h2) sections.push({ heading: h2[1].trim(), lines: [] });
    else sections[sections.length - 1].lines.push(l);
  }
  const references = [];
  const body = [];
  for (const s of sections) {
    if (s.heading && /^references?$/i.test(s.heading)) {
      for (const it of mdBlocks(s.lines).flatMap((b) => (b.type === "list" ? b.items : []))) {
        const link = it.match(/^\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)\s*(?:[—–:-]\s*)?(.*)$/);
        references.push(link ? { label: link[1], url: link[2], note: link[3] || null } : { label: it, url: null, note: null });
      }
      continue;
    }
    const heading = s.heading && (/^[\w.-]+\.(pcapng|pcap|cap)$/i.test(s.heading) ? traceLabel(s.heading) : s.heading);
    const blocks = mdBlocks(s.lines);
    if (blocks.length || heading) body.push({ heading, blocks });
  }
  return { title, intro: body[0]?.heading === null ? body.shift().blocks : [], sections: body, references };
}
const missionLine = (md, key) => (md.match(new RegExp("^\\s*(?:[-*]\\s+)?\\*{0,2}" + key + ":\\*{0,2}\\s*(.+)$", "mi")) || [])[1]?.trim() || null;
// Trace documents (out/<trace>.md, or traces/<lab>/ beside a labs/ folder), linked on GitHub.
function traceDocs(dir) {
  const places = [path.join(dir, "out"), path.join(path.dirname(path.dirname(dir)), "traces", path.basename(dir))];
  const docs = [];
  for (const p of places) {
    if (!fs.existsSync(p)) continue;
    for (const f of fs.readdirSync(p).sort()) {
      if (!f.endsWith(".md") || !fs.existsSync(path.join(p, f.replace(/\.md$/, ".provenance.json")))) continue;
      docs.push({ label: traceLabel(f.replace(/\.md$/, "")), url: BLOB_URL + "/" + rel(path.join(p, f)).replace(/^examples\//, "") });
    }
    if (docs.length) break;
  }
  return docs;
}
// A code span naming a capture file (`../ioc/ioc.pcap`) becomes words ("the ioc trace"): the site names no capture file.
const tracePathToWords = (t) => t.replace(/`(?:[^`\s]*\/)?([\w.-]+)\.(?:pcapng|pcap|cap)`/g, (_, n) => "the " + traceLabel(n).toLowerCase());
const blockWords = (b) =>
  b.type === "p" ? { ...b, text: tracePathToWords(b.text) }
  : b.type === "list" ? { ...b, items: b.items.map(tracePathToWords) }
  : b.type === "table" ? { ...b, rows: b.rows.map((r) => r.map(tracePathToWords)) }
  : b.type === "mermaid" ? { ...b, code: mermaidSafe(mermaidTraceWords(b.code)) }
  : b.type === "code" ? { ...b, code: bareTraceWords(b.code) }
  : b;
// A bare capture name in a diagram or code block (attack.pcap, ../ioc/ioc.pcap) becomes words too.
// A Mermaid "subgraph attack.pcap" gets an id and a bracketed title ("subgraph attack_trace [Attack trace]"),
// so the diagram still draws; elsewhere the name becomes "attack trace" (no ":", which ends a message).
const BARE_TRACE = /(?:[\w.~-]*\/)*([\w-]+(?:\.[\w-]+)*?)\.(?:pcapng|pcap|cap)\b/g;
const traceWords = (n) => traceLabel(n).toLowerCase().replace(/:\s*/g, " ");
const bareTraceWords = (t) => t.replace(BARE_TRACE, (_, n) => traceWords(n));
const mermaidTraceWords = (code) =>
  code
    .replace(/^(\s*subgraph\s+)(?:[\w.~-]*\/)*([\w-]+(?:\.[\w-]+)*?)\.(?:pcapng|pcap|cap)\b[ \t]*$/gm, (_, head, n) => head + traceWords(n).replace(/\W+/g, "_") + " [" + traceLabel(n) + "]")
    .replace(BARE_TRACE, (_, n) => traceWords(n));
// In a sequence diagram a ";" ends a statement, so a message text holding one ("ip=127.0.0.1;cat
// /etc/passwd") does not draw: after a line's first ":" it is written as Mermaid's entity #59;, which shows ";".
const mermaidSafe = (code) =>
  /^\s*sequenceDiagram/.test(code) ? code.split("\n").map((l) => l.replace(/^([^:]*:)(.*)$/, (_, head, msg) => head + msg.replace(/;/g, "#59;"))).join("\n") : code;
// Each lab's mechanism is stored once in catalog.json's "mechanisms" map; a rule holds its key.
const mechanisms = {};
function mechanismFor(run, ruleId, original, where) {
  const hit = findLab(run, ruleId, original, where);
  if (!hit) { mechanismLog.push("  mechanism -                                             " + where); return null; }
  const m = parseMechanism(read(path.join(hit.dir, "mechanism.md")));
  const mission = read(path.join(hit.dir, "mission.md"));
  const labPath = rel(hit.dir).replace(/^examples\//, "");
  mechanismLog.push("  mechanism " + (path.basename(hit.dir) + " (" + hit.how + ")").padEnd(54) + where);
  if (mechanisms[labPath]) return labPath;
  mechanisms[labPath] = {
    title: scrub(m.title),
    // A single-lab run keeps its lab in lab/: name it after the run folder instead.
    lab: { name: path.basename(hit.dir) === "lab" ? path.basename(path.dirname(hit.dir)) + "/lab" : path.basename(hit.dir), url: EXAMPLES_URL + "/" + labPath },
    standards: missionLine(mission, "Standards") && tracePathToWords(scrub(missionLine(mission, "Standards"))),
    method: missionLine(mission, "Method") && tracePathToWords(scrub(missionLine(mission, "Method"))),
    intro: m.intro.map(blockWords),
    sections: m.sections.map((s) => ({ ...s, blocks: s.blocks.map(blockWords) })),
    references: m.references.map((r) => ({ ...r, label: tracePathToWords(r.label), note: r.note && tracePathToWords(r.note) })),
    traceDocs: traceDocs(hit.dir),
  };
  return labPath;
}

function main() {
  const table = readRunTable();
  const rules = [];
  const reviews = [];
  fs.rmSync(outFiles, { recursive: true, force: true });

  for (const k of Object.keys(NOT_IN_CATALOG)) if (!fs.existsSync(path.join(examples, k))) throw new Error(`build-catalog: NOT_IN_CATALOG names "${k}", which is not a folder in examples/.`);
  for (const run of fs.readdirSync(examples).sort()) {
    const runDir = path.join(examples, run);
    if (!fs.statSync(runDir).isDirectory()) continue;
    if (NOT_IN_CATALOG[run]) {
      console.log(`  skipped run ${run} (${NOT_IN_CATALOG[run]})`);
      continue;
    }
    const meta = table[run] || { date: run.slice(0, 10), skill: null };
    const hasRuleFiles = (d) => fs.readdirSync(d).some((f) => /\.(xml|rules)$/.test(f));
    const ruleDirs = [];
    if (fs.existsSync(path.join(runDir, "rules"))) ruleDirs.push(runDir);
    for (const sub of fs.readdirSync(runDir)) {
      const d = path.join(runDir, sub);
      if (!fs.statSync(d).isDirectory()) continue;
      // A rules dir either nests its rules in rules/ or, named rules-<engine>/ or <engine>-rules/,
      // holds the rule files directly.
      if (fs.existsSync(path.join(d, "rules")) || (/^(?:rules-.+|.+-rules)$/.test(sub) && hasRuleFiles(d))) ruleDirs.push(d);
    }

    for (const dir of ruleDirs) {
      // A rules-only dir (rules-suricata/, mmt-rules/) shares the run's report; a sub-run dir
      // (e2e broadworks/danfoss) keeps its own.
      const dirReport = fs.existsSync(path.join(dir, "report.md")) ? path.join(dir, "report.md") : path.join(runDir, "report.md");
      const report = parseReport(dirReport);
      const runReadme = read(path.join(runDir, "README.md")) + read(dirReport);
      const rulesDir = fs.existsSync(path.join(dir, "rules")) ? path.join(dir, "rules") : dir;
      // Skill: named in examples/README.md, else the skill the run's README/report names most often.
      let skill = meta.skill;
      if (!skill) {
        const counts = SKILLS.map((s) => [s, (runReadme.match(new RegExp(`\\b${s}\\b`, "g")) || []).length]).sort((a, b) => b[1] - a[1]);
        skill = counts[0][1] > 0 ? counts[0][0] : null;
      }
      // Runs that predate the skill names in their README: an mmt-security run tested with
      // test_rule.sh (an mmt-rule-generator script) and no converter was made by mmt-rule-generator.
      if (!skill && /test_rule\.sh/.test(runReadme) && fs.readdirSync(rulesDir).some((f) => f.endsWith(".xml"))) skill = "mmt-rule-generator";
      // Engine hint for files whose name says neither snort nor suricata: the dir name, and for a
      // bare rules/ dir the sibling that claims the other engine.
      const dirBase = path.basename(rulesDir);
      const siblings = new Set(fs.readdirSync(runDir));
      const dirHint = /snort/i.test(dirBase)
        ? "snort"
        : /suricata/i.test(dirBase)
          ? "suricata"
          : dirBase === "rules" && siblings.has("rules-suricata") && !siblings.has("rules-snort")
            ? "snort"
            : dirBase === "rules" && siblings.has("rules-snort") && !siblings.has("rules-suricata")
              ? "suricata"
              : null;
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
      const review = skill === REVIEW_SKILL;
      const folderKey = dir === runDir ? run : `${run}/${path.basename(dir)}`;
      const reviewInfo = review ? reviewMeta(runDir, folderKey) : null;
      const firstOfDir = rules.length;

      for (const file of files) {
        const abs = path.join(rulesDir, file);
        const original = read(abs);
        const { text, removed } = stripEvidence(original, file.endsWith(".xml"));
        if (removed.length) strippedLog[rel(abs)] = removed.map((l) => l.trim());
        const engine = engineOf(file, skill, dirHint);
        const parsed = engine === "mmt-security" ? parseMmt(text) : parseSig(text, file);
        const role = review ? "reviewed" : converter ? (engine === "mmt-security" ? "converted" : "source") : "generated";
        // A generated rule is credited to its engine's generator skill; a converter run keeps the
        // run's converter skill on both the source and the converted rule, and a review run keeps
        // the review skill on the rule it reviewed.
        const ruleSkill = converter || review ? skill : { snort: "snort-rule-generator", suricata: "suricata-rule-generator", "mmt-security": "mmt-rule-generator" }[engine] ?? skill;
        const sitePath = rel(abs).replace(/^examples\//, "");
        fs.mkdirSync(path.dirname(path.join(outFiles, sitePath)), { recursive: true });
        fs.writeFileSync(path.join(outFiles, sitePath), text);
        const download = `rules/${sitePath}`;
        for (const lf of licence.files) fs.copyFileSync(path.join(rulesDir, lf), path.join(path.dirname(path.join(outFiles, sitePath)), lf));

        // A reviewed rule's comments say what changed from the original and may name a CVE the
        // original cited by mistake, so only its rule logic and the report title are read for CVE ids.
        const cveText = review ? text.replace(XML_COMMENT, "") : text;
        const cves = [...new Set([...(cveText + (report?.title || "")).matchAll(/CVE-\d{4}-\d{4,}/g)].map((m) => m[0]))];
        // A rule that reads attributes of the ocip protocol needs the run's MMT-DPI plugin (its source is in the run folder).
        const plugin = parsed.protocols.includes("ocip") && fs.existsSync(path.join(dir, "plugin")) ? { name: "ocip" } : null;

        rules.push({
          slug: rel(abs).replace(/^examples\//, "").replace(/\.(xml|rules)$/, "").replace(/[^a-zA-Z0-9]+/g, "-").toLowerCase(),
          file,
          engine,
          role,
          // A reviewed rule: where the rule it reviews comes from and the complaint it answers
          // (feedback.json, rule.origin and report.type).
          ...(reviewInfo && { origin: reviewInfo.origin, reportType: reviewInfo.reportType }),
          ...parsed,
          cves,
          plugin,
          skill: ruleSkill,
          run: { folder: run, sub: dir === runDir ? null : path.basename(dir), date: meta.date, url: `${EXAMPLES_URL}/${folderKey}` },
          status: report?.status || meta.status || "UNKNOWN",
          report: report && { summary: scrub(report.summary), limitGroups: groupLimits(detectionLimits(folderKey, report.limits, read(dirReport)), rel(abs)) },
          ...referencesFor(folderKey, report?.sources ?? []),
          mechanism: mechanismFor(run, parsed.ruleId, original, rel(abs)),
          licence: { name: licence.name, url: licence.url },
          text,
          bytes: Buffer.byteLength(text),
          download,
        });
      }
      if (review) reviews.push({ folder: folderKey, status: report?.status ?? null, published: rules.slice(firstOfDir), superseded: all.filter((f) => !files.includes(f)), rulesDir });
    }
  }
  reviews.forEach(assertReview);

  // catalog.ts types Rule as a role-discriminated union: a reviewed rule must carry a valid
  // origin, report type and review status, and no other rule may carry any of them. catalog.json
  // is imported as a cast, so this is the runtime guard for what the type system cannot see.
  for (const r of rules) {
    if (r.role === "reviewed") {
      if (!REVIEW_ORIGINS.includes(r.origin)) throw new Error(`build-catalog: reviewed rule "${r.file}" (run "${r.run.folder}") has no valid origin: ${JSON.stringify(r.origin)}. A reviewed rule comes from ${REVIEW_ORIGINS.join(", ")}.`);
      if (!REVIEW_REPORT_TYPES.includes(r.reportType)) throw new Error(`build-catalog: reviewed rule "${r.file}" (run "${r.run.folder}") has no valid reportType: ${JSON.stringify(r.reportType)}. A review answers ${REVIEW_REPORT_TYPES.join(" or ")}.`);
      if (!REVIEW_STATUS.includes(r.status)) throw new Error(`build-catalog: reviewed rule "${r.file}" (run "${r.run.folder}") has status "${r.status}"; a review ends ${REVIEW_STATUS.join(", ")}.`);
    } else {
      if (r.origin !== undefined) throw new Error(`build-catalog: ${r.role} rule "${r.file}" (run "${r.run.folder}") carries origin "${r.origin}"; only a reviewed rule has one.`);
      if (r.reportType !== undefined) throw new Error(`build-catalog: ${r.role} rule "${r.file}" (run "${r.run.folder}") carries reportType "${r.reportType}"; only a reviewed rule has one.`);
      if (r.status === "WONT_FIX") throw new Error(`build-catalog: ${r.role} rule "${r.file}" (run "${r.run.folder}") is WONT_FIX; only a reviewed rule can be.`);
    }
  }

  // Link each converted rule to its source rule from the same run, and back.
  for (const r of rules) {
    if (r.role === "source" || r.role === "converted") {
      const twin = rules.find((o) => o !== r && o.run.folder === r.run.folder && o.run.sub === r.run.sub && o.role === (r.role === "source" ? "converted" : "source"));
      r.twin = twin ? twin.slug : null;
    }
  }

  const json = JSON.stringify({ generatedFrom: "examples/", count: rules.length, rules, mechanisms }, null, 2);
  guardLeaks(json);
  guardTraces({ rules, mechanisms });
  fs.mkdirSync(path.dirname(outJson), { recursive: true });
  fs.writeFileSync(outJson, json);
  for (const d of new Set(droppedLog)) console.log(d);
  for (const c of limitCounts) console.log(c);
  for (const c of mechanismLog) console.log(c);
  console.log(`mechanism: ${rules.filter((r) => r.mechanism).length} of ${rules.length} rules explained by a cyberlab lab's mechanism.md (${Object.keys(mechanisms).length} labs)`);
  for (const [f, ls] of Object.entries(strippedLog)) for (const l of ls) console.log(`  stripped comment ${f}: ${l.slice(0, 110)}`);
  console.log(`catalog: ${rules.length} rules from ${new Set(rules.map((r) => r.run.folder)).size} runs -> ${path.relative(site, outJson)}`);
  for (const r of rules) console.log(`  ${r.status.padEnd(8)} ${r.engine.padEnd(12)} ${String(r.ruleId).padEnd(8)} ${r.role.padEnd(9)} ${r.skill || "-"}  examples/${r.download.replace(/^rules\//, "")}`);
}

main();
