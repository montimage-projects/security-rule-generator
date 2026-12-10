# Feature map: landing page

Rubric for `.claude/skills/verify-site/SKILL.md`. Keep this file identical to its copy in `.agents/skills/verify-site/`.
Base: a4e3945 · App type: web app (static multi-page build)

| ID | Feature | How to reach | Action | Expected result | Mutates | Source |
|---|---|---|---|---|---|---|
| F1 | Site builds and serves | `npm ci`, `npm run build`, `npm run preview -- --port 4173 --strictPort` in `landing-page/` | wait for ready | build exits 0 with `check-dist:` in its output; GET / → 200 within 30 s | no (writes gitignored build output) | landing-page/package.json:9,12, landing-page/scripts/check-dist.mjs:30 |
| F2 | index page | `GET http://localhost:4173/index.html` | fetch | 200 and `<title>SecRuleGen · Detection rules proven on attack and benign traces</title>` | no | landing-page/index.html (`<title>`), landing-page/vite.config.ts:16-23 |
| F3 | catalog page | `GET http://localhost:4173/catalog.html` | fetch | 200 and `<title>Rule catalog · SecRuleGen</title>` | no | landing-page/catalog.html (`<title>`), landing-page/vite.config.ts:16-23 |
| F4 | docs page | `GET http://localhost:4173/docs.html` | fetch | 200 and `<title>Getting started · SecRuleGen</title>` | no | landing-page/docs.html (`<title>`), landing-page/vite.config.ts:16-23 |
| F5 | changelog page | `GET http://localhost:4173/changelog.html` | fetch | 200 and `<title>Changelog · SecRuleGen</title>` | no | landing-page/changelog.html (`<title>`), landing-page/vite.config.ts:16-23 |
| F6 | privacy page | `GET http://localhost:4173/privacy.html` | fetch | 200 and `<title>Privacy Policy · SecRuleGen</title>` | no | landing-page/privacy.html (`<title>`), landing-page/vite.config.ts:16-23 |
| F7 | tii-ssrc-23 page | `GET http://localhost:4173/tii-ssrc-23.html` | fetch | 200 and `<title>Case study: TII-SSRC-23 · SecRuleGen</title>` | no | landing-page/tii-ssrc-23.html (`<title>`), landing-page/vite.config.ts:16-23 |
| F8 | kitsune page | `GET http://localhost:4173/kitsune.html` | fetch | 200 and `<title>Case study: Kitsune · SecRuleGen</title>` | no | landing-page/kitsune.html (`<title>`), landing-page/vite.config.ts:16-23 |
| F9 | attack-us26 page | `GET http://localhost:4173/attack-us26.html` | fetch | 200 and `<title>Case study: ATT&amp;CK NetworkEnterprise-US26 (pilot and batch 2) · SecRuleGen</title>` | no | landing-page/attack-us26.html (`<title>`), landing-page/vite.config.ts:16-23 |
| F10 | Unknown path | `GET http://localhost:4173/verify-unknown-path` | fetch | 404 (as GitHub Pages serves it) | no | the user's answer in the verify-setup plan (2026-12-10) |
| F11 | Interactive parts: tabs, dialogs, diagrams | any page | click | not driven: UNVERIFIED (no browser tool) | no | landing-page/src/ |
