# SecRuleGen site

Landing page, rule catalog, TII-SSRC-23 case study, docs, changelog and privacy pages for this repo. Vite + React 19 + Tailwind CSS 4, shadcn/ui components (Radix) and lucide icons.

```bash
cd landing-page
npm install
npm run dev       # http://localhost:5173 (regenerates the catalog first)
npm run build     # static site in dist/, every page prerendered
npm run preview   # serve dist/ on http://localhost:4173
```

## How it fits together

| Path | What it is |
|---|---|
| `index.html`, `catalog.html`, `tii-ssrc-23.html`, `docs.html`, `changelog.html`, `privacy.html` | One HTML entry per page (multi-page build, no client router), so `dist/` works on any static host |
| `src/pages/*.tsx` | Page components; the words come from `COPY.md` |
| `src/components/ui/` | shadcn/ui primitives (button, badge, input, tabs, sheet), themed with the brand kit in `../assets/logo` |
| `scripts/build-catalog.mjs` | Reads `../examples/*/rules/`, each run's `report.md` and, for a rule tested on a cyberlab lab, that lab's `mechanism.md` and the `Standards:`/`Method:` lines of its `mission.md` (the rule page's *How it happens* tab: who attacks whom, sequence diagrams drawn in the browser by a bundled Mermaid, the method followed; trace headings are renamed so no capture file name is published), writes `src/generated/catalog.json` and copies each rule file and its licence notice to `public/rules/` for download. Traces, reports, logs and provenance files are not copied to the site; each rule records its run folder's GitHub URL (`run.url`), and the catalog's Run files button links there. Comment lines in a rule that point at test evidence (pcaps, `check/pcap/`, `check/lab/`, provenance) are stripped from the published copy; the build checks that the rule logic is unchanged. Runs before `dev` and `build`; both outputs are git-ignored |
| `src/lib/catalog.ts` | Catalog types, search text, the per-engine "Use it" steps, the agent prompt and the Run files link |
| `src/pages/CaseStudy.tsx` | The TII-SSRC-23 case study: the run's method, results, paper and public-rule comparisons, caveats and its 62 rules. Numbers are copied from `../examples/2026-11-19-tii-ssrc-23/report-full.md` (comments name each source); its rule ids link to `catalog.html#<slug>` |
| `src/entry-server.tsx`, `scripts/prerender.mjs` | Render each page to HTML at build time; the client hydrates it |
| `scripts/check-dist.mjs` | Fails the build when `dist/` serves or links a capture file, or when a `catalog.html#<slug>` link names no rule in the catalog |
| `COPY.md` | The site copy, with `[proof needed — …]` markers for facts nobody has supplied yet |

## Adding a rule to the catalog

Add a run folder under `examples/` (see `examples/README.md`) and rebuild. The generator reads the rule's id, title, attributes or keywords from the rule file, its status, summary, limits and sources from `report.md`, and its title and skill from the run table in `examples/README.md`. Map the run folder (or run/sub folder) to an attack in `ATTACK_OF` in `scripts/build-catalog.mjs` and give that attack a note and public references in `data/attack-references.json`; the build stops with an error when either is missing. A run whose rules dir holds no catalog rule (an engine experiment, a duplicate of a stock rule) is listed with a reason in `NOT_IN_CATALOG` instead; the build logs each skip and throws when a listed folder does not exist. Known limits keep only what the report says about the rule's detection; limits about how the run went match a pattern in `RUN_DETAIL` and are dropped (listed in the build log), `data/limits-override.json` adds verbatim detection sentences from dropped items, and the build throws if catalog.json matches a pattern in `LEAKS` (API request ids, agent ids, advisor and safeguard notes, repo state, compose projects, a 64-hex digest, a lab-run id, a host path below a user home or the private temp root, a container's capture-mount path).

## Deploying

The site is deployed to GitHub Pages (https://montimage-projects.github.io/security-rule-generator/) by `../.github/workflows/pages.yml`: `npm ci` and `npm run build` in `landing-page/` on Node 22, then `landing-page/dist` is uploaded and deployed. The workflow runs on pushes to `main` that touch `landing-page/`, `examples/` or `LICENSE`, and on manual dispatch.

`base: "./"` keeps every link relative, so `dist/` can also be served from any static host, at a domain root or a sub-path (GitHub Pages project site, S3, nginx). Before publishing, replace the `[proof needed — …]` markers (release dates, privacy hosting facts) and have the privacy policy reviewed.
