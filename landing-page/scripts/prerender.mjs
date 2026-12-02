#!/usr/bin/env node
// Replace <!--app--> in each built page with its server-rendered HTML, so every page
// ships real content (crawlers, no-JS readers, and the text checks see the copy).
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const { render } = await import(pathToFileURL(path.join(site, "dist-ssr/entry-server.js")).href);
for (const page of ["index", "catalog", "docs", "changelog", "privacy", "tii-ssrc-23", "kitsune", "attack-us26"]) {
  const file = path.join(site, "dist", `${page}.html`);
  const html = fs.readFileSync(file, "utf8");
  if (!html.includes("<!--app-->")) throw new Error(`${page}.html: no <!--app--> placeholder`);
  fs.writeFileSync(file, html.replace("<!--app-->", render(page)));
  console.log(`prerendered ${page}.html`);
}
fs.rmSync(path.join(site, "dist-ssr"), { recursive: true, force: true });
