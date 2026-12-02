#!/usr/bin/env node
// Post-build check: dist/ must serve no capture file and link to none, and every
// catalog.html#<slug> link must name a rule in src/generated/catalog.json.
// Fails on a .pcap/.pcapng/.cap file anywhere in dist/, an href= or download= attribute that points
// at one in the HTML, or a quoted path or URL ending in one (no spaces) in the JS bundle. Prose that
// mentions pcaps, and commands with a /path/to/... placeholder inside a longer string, do not match.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dist");
const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
const files = walk(dist);
const problems = [];
for (const f of files) {
  const rel = path.relative(dist, f);
  if (/\.(pcap|pcapng|cap)$/i.test(f)) problems.push(`trace file: ${rel}`);
  if (/\.html$/.test(f)) for (const m of fs.readFileSync(f, "utf8").matchAll(/\b(?:href|download)\s*=\s*["']([^"']*\.(?:pcap|pcapng|cap))["']/gi)) problems.push(`${rel}: link to ${m[1]}`);
  if (/\.js$/.test(f)) for (const m of fs.readFileSync(f, "utf8").matchAll(/["'`]([^"'`\s]*\.(?:pcap|pcapng|cap))["'`]/gi)) problems.push(`${rel}: path ${m[1]}`);
}
// Every catalog.html#<slug> link on a page must name a rule in the generated catalog.
const slugs = new Set(JSON.parse(fs.readFileSync(path.resolve(dist, "../src/generated/catalog.json"), "utf8")).rules.map((r) => r.slug));
for (const f of files.filter((f) => /\.html$/.test(f)))
  for (const m of fs.readFileSync(f, "utf8").matchAll(/href="catalog\.html#([^"]+)"/g)) if (!slugs.has(m[1])) problems.push(`${path.relative(dist, f)}: catalog link to unknown rule #${m[1]}`);
if (problems.length) {
  console.error(`check-dist: dist/ would serve or link a trace, or link a missing rule:\n  ${problems.join("\n  ")}`);
  process.exit(1);
}
console.log(`check-dist: ${files.length} files, no trace file or trace link, every catalog link resolves`);
