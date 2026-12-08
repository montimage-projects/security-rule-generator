
const pptxgen = require('pptxgenjs');
// vendor/apply_theme.js: the pptx skill's theme script, unmodified (Apache-2.0, see vendor/LICENSE.txt).
const { applyTheme } = require('./vendor/apply_theme.js');
// Deck edition: for a new one, bump VERSION, set DATE and add a row to the table in presentation/README.md.
const VERSION = '1.0';
const DATE = '2026-12-08';
const DATE_LONG = new Date(DATE + 'T00:00:00Z').toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
const OUT = process.env.OUT || `${__dirname}/SecRuleGen-overview-v${VERSION}.pptx`, ASSETS = process.env.ASSETS || `${__dirname}/assets`;
const LOGO = ASSETS + '/montimage-logo-white.png', HEX = ASSETS + '/hex-security.jpg';
const pres = new pptxgen();
pres.layout = 'LAYOUT_WIDE';
pres.title = 'SecRuleGen: network-detection rules that come with their own proof';
pres.author = 'Luong NGUYEN';
pres.company = 'Montimage';
pres.subject = `Version ${VERSION}, ${DATE}`;
const THEME = { name: 'Montimage', headFontFace: 'Calibri', bodyFontFace: 'Calibri',
  colors: { dk1: '1F2A3C', lt1: 'FFFFFF', dk2: '203B74', lt2: 'EEF3F9', accent1: '3A8FD6', accent2: 'E9AB34',
    accent3: '7B52D9', accent4: '8896A7', accent5: 'C8402F', accent6: '60B9E3', hlink: '3A8FD6', folHlink: '7B52D9' } };
pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
const C = pres.SchemeColor;
const HX = { navy: '203B74', dark: '1A2F5A', blue: '3A8FD6', light: '60B9E3', snort: '3A8FD6', suri: '7B52D9', mmt: 'B97A12', gold: 'E9AB34',
  gray: '8896A7', red: 'C8402F', text: '1F2A3C', muted: '4A5568', grid: 'E3E8EE', paleBlue: '9CC7EE', sub: 'C9D6EA' };

pres.defineSlideMaster({ title: 'TITLE_DARK', background: { color: HX.dark }, objects: [
  { image: { path: HEX, altText: 'Hexagon security pattern', x: 8.33, y: 0, w: 5.0, h: 7.5, sizing: { type: 'cover', w: 5.0, h: 7.5 } } },
  { image: { path: LOGO, altText: 'Montimage logo', x: 0.6, y: 0.55, w: 2.2, h: 0.41 } },
  { placeholder: { options: { name: 'title', type: 'title', x: 0.6, y: 1.9, w: 7.4, h: 1.1, fontSize: 50, bold: true, color: C.background1, valign: 'bottom', align: 'left', margin: 0 }, text: '' } },
  { placeholder: { options: { name: 'body', type: 'body', x: 0.6, y: 3.1, w: 7.4, h: 1.0, fontSize: 24, color: 'E9AB34', valign: 'top', margin: 0 }, text: '' } },
] });
pres.defineSlideMaster({ title: 'CONTENT', background: { color: 'FFFFFF' }, margin: [0.4, 0.5, 0.6, 0.5],
  slideNumber: { x: 12.25, y: 7.05, w: 0.6, h: 0.3, fontSize: 10, color: '4A5568', align: 'right' },
  objects: [
    { rect: { x: 0, y: 0, w: 13.333, h: 0.95, fill: { color: HX.navy }, line: { type: 'none' } } },
    { image: { path: LOGO, altText: 'Montimage logo', x: 11.0, y: 0.31, w: 1.85, h: 0.34 } },
    { text: { text: `SecRuleGen  |  Luong NGUYEN  |  Montimage  |  v${VERSION}  |  ${DATE_LONG}`, options: { x: 0.5, y: 7.05, w: 8, h: 0.3, fontSize: 10, color: '4A5568', margin: 0 } } },
    { placeholder: { options: { name: 'title', type: 'title', x: 0.5, y: 0.08, w: 10.3, h: 0.8, fontSize: 26, bold: true, color: C.background1, valign: 'middle', align: 'left', margin: 0 }, text: '' } },
  ] });
pres.defineSlideMaster({ title: 'CLOSING_DARK', background: { color: HX.dark }, objects: [
  { image: { path: HEX, altText: 'Hexagon security pattern', x: 8.33, y: 0, w: 5.0, h: 7.5, sizing: { type: 'cover', w: 5.0, h: 7.5 } } },
  { image: { path: LOGO, altText: 'Montimage logo', x: 0.6, y: 0.55, w: 2.2, h: 0.41 } },
  { placeholder: { options: { name: 'title', type: 'title', x: 0.6, y: 1.5, w: 7.4, h: 0.9, fontSize: 40, bold: true, color: C.background1, valign: 'middle', align: 'left', margin: 0 }, text: '' } },
] });

let objN = 0;
const nm = (p) => p + '-' + (++objN);
function T(s, text, o) { s.addText(text, Object.assign({ isTextBox: true, margin: 0, color: C.text1, fontSize: 14, valign: 'top', objectName: nm('text') }, o)); }
function box(s, x, y, w, h, fill, extra) { s.addShape(pres.shapes.ROUNDED_RECTANGLE, Object.assign({ x, y, w, h, rectRadius: 0.06, fill, line: { type: 'none' }, objectName: nm('box') }, extra || {})); }
function boxT(s, x, y, w, h, fill, text, o) {
  s.addText(text, Object.assign({ shape: pres.shapes.ROUNDED_RECTANGLE, rectRadius: 0.06, x, y, w, h, fill, line: { type: 'none' }, margin: 9, fontSize: 14, color: C.text1, valign: 'middle', align: 'left', objectName: nm('card') }, o));
}
function arrowR(s, x, y, w, color) { s.addShape(pres.shapes.LINE, { x, y, w, h: 0, line: { color: color || HX.gray, width: 2, endArrowType: 'triangle' }, objectName: nm('arrow') }); }
function arrowL(s, x, y, w, color) { s.addShape(pres.shapes.LINE, { x, y, w, h: 0, line: { color: color || HX.gray, width: 2, beginArrowType: 'triangle' }, objectName: nm('arrow') }); }
function dot(s, x, y, d, color, text, o) {
  s.addText(text || '', Object.assign({ shape: pres.shapes.OVAL, x, y, w: d, h: d, fill: { color }, line: { type: 'none' }, align: 'center', valign: 'middle', margin: 0, fontSize: 13, bold: true, color: C.background1, objectName: nm('dot') }, o || {}));
}
const bullets = (arr, o) => arr.map((t, j) => ({ text: t, options: Object.assign({ bullet: true, breakLine: j < arr.length - 1 }, o || {}) }));
const label = (s, text, x, y, w, color) => T(s, text, { x, y, w, h: 0.3, fontSize: 12, bold: true, color: color || C.text2, charSpacing: 2 });
function chartBase() {
  return { catAxisLabelColor: HX.muted, valAxisLabelColor: HX.muted, catAxisLabelFontSize: 11, valAxisLabelFontSize: 10,
    catAxisLabelFontFace: '+mn-lt', valAxisLabelFontFace: '+mn-lt', valGridLine: { color: HX.grid, size: 0.75 }, catGridLine: { style: 'none' },
    catAxisLineShow: false, valAxisLineShow: false,
    showTitle: true, titleFontSize: 13, titleColor: HX.text, titleFontFace: '+mn-lt', titleBold: true,
    showLegend: true, legendPos: 't', legendFontSize: 11, legendFontFace: '+mn-lt', legendColor: HX.text,
    dataLabelFontSize: 10, dataLabelColor: HX.text, dataLabelFontFace: '+mn-lt', barGapWidthPct: 60 };
}
function content(sec, title) { const s = pres.addSlide({ masterName: 'CONTENT', sectionTitle: sec }); s.addText(title, { placeholder: 'title' }); return s; }
const TINT = { blue: { color: C.accent1, transparency: 88 }, gold: { color: C.accent2, transparency: 80 }, grayT: { color: C.background2 }, red: { color: C.accent5, transparency: 88 } };

// ===== 1. Title
pres.addSection({ title: 'Opening' });
{
  const s = pres.addSlide({ masterName: 'TITLE_DARK', sectionTitle: 'Opening' });
  s.addText('SecRuleGen', { placeholder: 'title' });
  s.addText('Network-detection rules that come with their own proof', { placeholder: 'body' });
  T(s, 'AI agent skills that write, convert and fix rules for MMT-Security, Snort 3 and Suricata 7, then replay them on lab traffic', { x: 0.6, y: 4.3, w: 7.2, h: 0.9, fontSize: 17, color: HX.sub });
  T(s, [{ text: 'Luong NGUYEN', options: { bold: true, fontSize: 18, color: C.background1, breakLine: true } }, { text: 'luong.nguyen@montimage.eu', options: { fontSize: 14, color: HX.light, breakLine: true } }, { text: `Montimage  ·  Version ${VERSION}  ·  ${DATE_LONG}`, options: { fontSize: 14, color: HX.sub } }], { x: 0.6, y: 5.6, w: 7, h: 1.2 });
  s.addNotes('Hello, I am Luong NGUYEN from Montimage. This talk is about SecRuleGen: a rule that ships with the traffic that proves it. You give one sentence (a CVE, an ATT&CK technique id, or a description of an attack), and an AI agent researches the attack, writes a detection rule for MMT-Security, Snort 3 or Suricata 7, and replays it on real attack and benign traffic before it calls the job done.');
}

// ===== 2. Problem
{
  const s = content('Opening', 'The problem, and how we solve it');
  label(s, 'TODAY', 0.5, 1.3, 3, C.accent5);
  label(s, 'WITH SECRULEGEN', 0.5, 3.45, 4, C.accent1);
  const today = [['Threat report', 'CVE · ATT&CK · blog post'], ['Expert writes it', 'by hand, in one engine\'s language'], ['Little replay', 'on real traffic'], ['In the field', 'false alarms and missed attacks']];
  const ours = [['One sentence', 'CVE, ATT&CK id or description'], ['AI agent', 'researches and designs the rule'], ['Replay', 'attack + benign lab traffic in pinned engines'], ['Rule + evidence', 'COMPLETE only if proven']];
  const W = 2.0, G = 0.35;
  const row = (arr, y, kind) => arr.forEach((it, i) => {
    const x = 0.5 + i * (W + G);
    let fill = kind === 't' ? { color: C.accent4, transparency: 80 } : TINT.blue, col = C.text1;
    if (kind === 't' && i === 3) fill = { color: C.accent5, transparency: 80 };
    if (kind === 'o' && i === 3) { fill = { color: C.text2 }; col = C.background1; }
    boxT(s, x, y, W, 1.35, fill, [{ text: it[0], options: { bold: true, fontSize: 16, color: col, breakLine: true } }, { text: it[1], options: { fontSize: 13, color: col } }]);
    if (i < 3) arrowR(s, x + W + 0.04, y + 0.675, G - 0.08, kind === 't' ? HX.gray : HX.blue);
  });
  row(today, 1.65, 't'); row(ours, 3.8, 'o');
  T(s, 'Every rule ships with the traffic that proves it.', { x: 0.5, y: 5.55, w: 9, h: 0.5, fontSize: 19, italic: true, bold: true, color: C.text2 });
  const stats = [['131', 'suspected defects found by a static audit of 94 existing MMT rules (each still to confirm in a lab)', C.accent5],
    ['0 of 12', 'generic flood types caught by public ET Open + Snort community rules on TII-SSRC-23', C.accent5],
    ['8 min', 'from one sentence to a tested FTP brute-force rule (70 agent tool calls)', C.text2]];
  stats.forEach((st, i) => {
    const y = 1.3 + i * 1.8;
    T(s, st[0], { x: 9.95, y, w: 2.9, h: 0.65, fontSize: 36, bold: true, color: st[2], valign: 'bottom' });
    T(s, st[1], { x: 9.95, y: y + 0.7, w: 2.9, h: 0.95, fontSize: 12 });
  });
  s.addNotes('Top row: how rules are made today. Someone reads a threat report, hand-writes a rule in one engine\'s language, often tests it on little or no real traffic, and the problems show up in the field. Two numbers make this concrete. A static audit of the 94 rules of our mmt-security fork produced 131 suspected defects (80 possible misses, 46 possible false positives, 5 bugs), hypotheses until reproduced in a lab. On the TII-SSRC-23 dataset, the public ET Open and Snort community rules caught none of the 12 generic flood types.\nBottom row: SecRuleGen. One sentence in; the agent researches and designs; the rule is replayed on attack and benign lab traffic in pinned containers; COMPLETE only if the evidence holds. The worked FTP example took 8 minutes.\nSources: examples/2026-11-25-triage-fork-rules/README.md; examples/2026-11-19-tii-ssrc-23/report-full.md section 9; examples/2026-11-26-secrulegen-ftp-password-guessing/README.md.');
}

// ===== 3. Primer
{
  const s = content('Opening', '60-second primer: what a detection rule does');
  const flow = [['Network packets', 'captured on a link'], ['Engine decodes', 'protocols and fields (DPI)'], ['Rule', 'a condition on those fields'], ['Alert', 'raised to the analyst']];
  flow.forEach((f, i) => {
    const x = 0.5 + i * 3.15, hot = i === 2;
    boxT(s, x, 1.3, 2.65, 1.1, hot ? { color: C.text2 } : TINT.grayT, [{ text: f[0], options: { bold: true, fontSize: 17, color: hot ? C.background1 : C.text1, breakLine: true } }, { text: f[1], options: { fontSize: 13, color: hot ? C.background1 : C.text1 } }], { align: 'center' });
    if (i < 3) arrowR(s, x + 2.69, 1.85, 0.42, HX.gray);
  });
  T(s, 'e.g. "FTP reply 530, five times from one server to one client within 60 s"', { x: 5.3, y: 2.5, w: 5.4, h: 0.35, fontSize: 12, italic: true, color: C.text2, align: 'center' });
  const eng = [['Snort 3', HX.snort, ['Cisco Talos, open source', 'Text signatures', 'One alert per matching packet']],
    ['Suricata 7', HX.suri, ['OISF, open source', 'Snort-style signatures, multi-threaded', 'One alert per matching packet']],
    ['MMT-Security', HX.mmt, ['Montimage', 'XML properties: event A THEN event B within a time window', 'One alert per incident']]];
  eng.forEach((e, i) => {
    const x = 0.5 + i * 2.9;
    box(s, x, 3.2, 2.7, 2.8, TINT.grayT);
    dot(s, x + 0.2, 3.4, 0.32, e[1]);
    T(s, e[0], { x: x + 0.62, y: 3.38, w: 2.0, h: 0.4, fontSize: 18, bold: true, valign: 'middle' });
    T(s, bullets(e[2]), { x: x + 0.2, y: 3.95, w: 2.35, h: 1.95, fontSize: 13, paraSpaceAfter: 4 });
  });
  box(s, 9.3, 3.2, 3.55, 2.8, { color: HX.navy });
  T(s, 'Packets vs incidents', { x: 9.5, y: 3.35, w: 3.2, h: 0.4, fontSize: 17, bold: true, color: C.background1 });
  T(s, 'Same SYN-flood capture, 3.84 M packets', { x: 9.5, y: 3.75, w: 3.2, h: 0.35, fontSize: 12, color: HX.sub });
  [['Snort', '4,179,793', HX.snort], ['Suricata', '3,586,016', HX.suri], ['MMT', '1,080', HX.gold]].forEach((r, i) => {
    const y = 4.25 + i * 0.5;
    dot(s, 9.5, y + 0.08, 0.2, r[2]);
    T(s, r[0], { x: 9.85, y, w: 1.3, h: 0.38, fontSize: 15, color: C.background1, valign: 'middle' });
    T(s, r[1] + ' alerts', { x: 10.95, y, w: 1.7, h: 0.38, fontSize: 15, bold: true, color: C.background1, align: 'right', valign: 'middle' });
  });
  T(s, 'TP = attack detected · FP = alert on benign traffic · FN = missed attack. How alerts are counted changes every score in this talk.', { x: 0.5, y: 6.25, w: 12.3, h: 0.4, fontSize: 13, color: C.text2 });
  s.addNotes('For those new to rules: packets come off the wire, the engine decodes the protocols (deep packet inspection), and a rule is a condition on the decoded fields; when it holds, the engine raises an alert.\nSnort 3 and Suricata 7 are the two widely used open-source IDS engines: text signatures, one alert per matching packet. MMT-Security is Montimage\'s engine: XML properties that chain events in time, one alert per incident.\nOn the same 3.84 million-packet SYN-flood capture, Snort raised 4.18 million alerts, Suricata 3.59 million and MMT 1,080. Same attack, different counting, which is why every benchmark later says how alerts were attributed.\nSource: examples/2026-11-19-tii-ssrc-23/report-full.md section 3.');
}

// ===== 4. At a glance
{
  const s = content('Opening', 'The project at a glance');
  const tiles = [
    ['WHAT', '6 agent skills', ['3 generators: description → rule', '2 converters: Snort / Suricata → MMT', '1 reviewer: complaint → fixed rule']],
    ['WHICH', '3 engines, any LLM', ['MMT-Security 1.2.20, Snort 3.7.3.0, Suricata 7.0.17', 'Claude (Opus, Sonnet) or a local model on vLLM / Ollama']],
    ['WHERE', 'Pinned Linux containers', ['Lab traffic from CyberLab', 'Runs on a Mac, an x86 server and a DGX Spark (arm64)', 'Rules land in the mmt-security check suite']],
    ['WHEN', '3 weeks of work', ['16 Nov → 7 Dec 2026', 'v0.1.0 on 20 Nov, v0.2.0 on 1 Dec', '78 commits, 69 merged pull requests']],
    ['WHO', 'One human, two AI agents', ['Luong NGUYEN: directs (and yells at) the agents', 'Claude Code: plans and implements', 'Devin: implements and runs the experiments']],
    ['HOW', '10 steps, evidence-gated', ['Research → design → write → replay → integrate → report', 'COMPLETE only when every check passes']],
  ];
  tiles.forEach((t, i) => {
    const x = 0.5 + (i % 3) * 4.15, y = 1.3 + Math.floor(i / 3) * 2.8;
    box(s, x, y, 3.95, 2.55, TINT.grayT);
    T(s, t[0], { x: x + 0.25, y: y + 0.2, w: 2, h: 0.3, fontSize: 13, bold: true, color: C.accent1, charSpacing: 2 });
    T(s, t[1], { x: x + 0.25, y: y + 0.5, w: 3.5, h: 0.45, fontSize: 20, bold: true, color: C.text2 });
    T(s, bullets(t[2]), { x: x + 0.25, y: y + 1.05, w: 3.5, h: 1.4, fontSize: 13, paraSpaceAfter: 3 });
  });
  s.addNotes('WHAT: six skills: three generators (one per engine), two converters from Snort and Suricata into MMT, one reviewer that reproduces and fixes a complaint about an existing rule.\nWHICH: pinned engine versions; the model is not built in: Claude Opus and Sonnet, and a local Qwen3.6-35B on vLLM.\nWHERE: the engines only run in pinned Linux containers; test traffic comes from CyberLab (next section); runs on a Mac, an x86 Linux server and a DGX Spark.\nWHEN: three weeks, two releases. Counts up to 7 Dec 2026: 78 commits on main (git log --until 2026-12-07T23:59:59 origin/main), 69 pull requests merged into main (gh pr list --state merged --base main --search "merged:<2026-12-08").\nWHO: one human and two AI agents. I direct the agents (and, honestly, yell at them when they cut corners); Claude Code plans and implements; Devin implements and runs the experiments.\nHOW: the ten-step workflow on the next slide.');
}

// ===== 5. Workflow
pres.addSection({ title: 'How we do it' });
{
  const s = content('How we do it', 'How it works: ten steps, each leaves evidence');
  const phases = [
    ['UNDERSTAND', [['0', 'Preflight', 'engines, repo sync, baseline'], ['1', 'Intake', 'brief, thresholds, permissions'], ['2', 'Research', 'sources, ATT&CK / CVE, tool modes']], 'brief.md · research.md'],
    ['DESIGN', [['3', 'Explain & design', 'a human approves the design'], ['4', 'DPI feasibility', 'are the fields really decoded?']], 'design notes · DPI verdict'],
    ['BUILD & PROVE', [['5', 'Write the rule', 'compile, lint'], ['6', 'Test & improve', 'attack + benign traces, up to 5 loops'], ['7', 'Integrate', 'check/ suite + regression']], 'rule · lab pcaps + provenance · test logs'],
    ['DELIVER', [['8', 'Report', 'status, evidence, limits'], ['9', 'Pull request', 'only after confirmation']], 'report.md · bundle · PR'],
  ];
  phases.forEach((p, i) => {
    const x = 0.5 + i * 3.15, hot = i === 2;
    boxT(s, x, 1.3, 2.9, 0.55, { color: hot ? C.accent2 : C.text2 }, p[0], { fontSize: 15, bold: true, color: hot ? C.text1 : C.background1, align: 'center', charSpacing: 2 });
    p[1].forEach((st, j) => {
      const y = 2.05 + j * 0.85;
      dot(s, x + 0.05, y + 0.05, 0.42, hot ? HX.mmt : HX.navy, st[0], { fontSize: 14 });
      T(s, [{ text: st[1], options: { bold: true, fontSize: 15, breakLine: true } }, { text: st[2], options: { fontSize: 12, color: C.text2 } }], { x: x + 0.6, y, w: 2.3, h: 0.75 });
    });
    box(s, x, 4.7, 2.9, 0.95, TINT.grayT);
    T(s, [{ text: 'EVIDENCE', options: { fontSize: 11, bold: true, color: C.accent1, charSpacing: 2, breakLine: true } }, { text: p[2], options: { fontSize: 13 } }], { x: x + 0.15, y: 4.78, w: 2.65, h: 0.8 });
    if (i < 3) arrowR(s, x + 2.93, 1.575, 0.2, HX.gray);
  });
  boxT(s, 0.5, 5.9, 12.35, 0.75, TINT.gold, [{ text: 'Human in the loop: ', options: { bold: true } }, { text: 'design approval at Step 3 and confirmation before any PR or issue. Unattended runs record each default answer in questions.md for review.' }], { fontSize: 14 });
  s.addNotes('The workflow shared by the generator and converter skills (the reviewer has its own Steps 0 to 8). UNDERSTAND: preflight, intake, research (sources, ATT&CK and CVE references, and every mode of a named tool from its source). DESIGN: the agent explains the attack and the signal, a human approves, then Step 4 checks that MMT-DPI really decodes the fields on real traces. BUILD & PROVE: write, test and improve on attack and benign traces for up to five loops, then register in the check suite and rerun the regression. DELIVER: a report with a status, and a PR only after confirmation. Every phase leaves files in a dated bundle.');
}

// ===== 6. Architecture
{
  const s = content('How we do it', 'Three ways in, one skill, pinned engines');
  const entries = [['Coding agent', '/mmt-rule-generator CVE-…'], ['Command line', 'secrulegen run … --json'], ['Python API', 'RuleAgent · LangGraph node']];
  entries.forEach((e, i) => boxT(s, 0.5, 1.3 + i * 1.1, 2.95, 0.95, TINT.grayT, [{ text: e[0], options: { bold: true, fontSize: 15, breakLine: true } }, { text: e[1], options: { fontSize: 12, color: C.text2, fontFace: 'Courier New' } }]));
  arrowR(s, 3.5, 2.85, 0.4, HX.gray);
  boxT(s, 3.95, 1.3, 2.65, 3.15, { color: C.text2 }, [{ text: 'Skill', options: { bold: true, fontSize: 22, breakLine: true } }, { text: 'SKILL.md workflow', options: { fontSize: 14, breakLine: true } }, { text: 'across the 6 skills:', options: { fontSize: 12, breakLine: true } }, { text: '40 reference docs, 88 scripts', options: { fontSize: 14 } }], { color: C.background1, align: 'center' });
  arrowR(s, 6.65, 2.1, 0.4, HX.gray); arrowR(s, 6.65, 3.7, 0.4, HX.gray);
  boxT(s, 7.1, 1.3, 2.7, 1.5, TINT.grayT, [{ text: 'Pinned containers', options: { bold: true, fontSize: 15, breakLine: true } }, { text: 'MMT · Snort 3.7.3.0 · Suricata 7.0.17', options: { fontSize: 13 } }]);
  boxT(s, 7.1, 2.95, 2.7, 1.5, TINT.gold, [{ text: 'CyberLab labs', options: { bold: true, fontSize: 15, breakLine: true } }, { text: 'real attack + benign traffic, provenance + verify', options: { fontSize: 13 } }]);
  arrowR(s, 9.85, 2.85, 0.4, HX.gray);
  boxT(s, 10.3, 1.3, 2.55, 3.15, { color: HX.dark }, [{ text: 'Outputs', options: { bold: true, fontSize: 18, breakLine: true } }, { text: 'rule file', options: { fontSize: 14, breakLine: true } }, { text: 'report.md', options: { fontSize: 14, breakLine: true } }, { text: 'evidence bundle', options: { fontSize: 14, breakLine: true } }, { text: '→ examples/ + rule catalog', options: { fontSize: 13, color: HX.gold } }], { color: C.background1, align: 'center' });
  T(s, 'Model choice: measured runs', { x: 0.5, y: 4.75, w: 6, h: 0.35, fontSize: 15, bold: true, color: C.text2 });
  [['Claude Sonnet 5.5', 'FTP rule COMPLETE in 8 min, 70 tool calls'], ['Claude Opus 5.5', 'two CVE reruns: 21 and 31 min, $9.11 and $13.82'], ['Qwen3.6-35B, local (DGX Spark)', 'finished in 36 min: 5.5 min of work + one 30-min runaway call']].forEach((r, i) => {
    const x = 0.5 + i * 4.18;
    box(s, x, 5.2, 4.0, 1.4, { color: C.background1 }, { line: { color: 'D5DCE4', width: 1 } });
    T(s, r[0], { x: x + 0.2, y: 5.32, w: 3.6, h: 0.35, fontSize: 15, bold: true, color: C.accent1 });
    T(s, r[1], { x: x + 0.2, y: 5.72, w: 3.6, h: 0.75, fontSize: 13 });
  });
  s.addNotes('Three ways to start the same run: a skill in a coding agent such as Claude Code; the secrulegen command line (JSON out, an exit code per status, good for CI); or the Python API, usable as a LangGraph node. All run the same SKILL.md. Its scripts start the engines in pinned containers and lease lab traffic from CyberLab. Outputs are a rule, a report and an evidence bundle, kept in examples/ and published in the rule catalog.\nModels: Claude Sonnet 5.5 finished the FTP example in 8 minutes; two Claude Opus 5.5 CVE reruns cost $9.11 (21 min) and $13.82 (31 min); a local Qwen3.6-35B on a DGX Spark finished in 36 minutes, 30 of them in one runaway model call, which led to token caps and timeouts.\nSources: docs/live-runs.md; examples/2026-11-18-e2e-v160-cyberlab-rerun/README.md; examples/2026-11-30-secrulegen-local-model-vllm/README.md.');
}

// ===== 7. CyberLab what
{
  const s = content('How we do it', 'CyberLab: verified attack traffic from throwaway labs');
  T(s, 'A sister agent skill: tell it what a trace must show; it builds the smallest isolated Docker lab, captures, tears down, and checks the pcap before handing it back.', { x: 0.5, y: 1.2, w: 12.35, h: 0.6, fontSize: 15, color: C.text2 });
  const steps = [['1', 'Claim', '"5+ failed FTP logins within 60 s"'], ['2', 'Standards', 'CVE, CWE, CAPEC, ATT&CK checked at the source'], ['3', 'Smallest lab', 'real victim server + generator + capture sidecar'], ['4', 'Check', 'expect.json: tshark counts, windows, values'], ['5', 'Hand-off', 'pcap + provenance + trace document']];
  steps.forEach((st, i) => {
    const x = 0.5 + i * 2.5;
    boxT(s, x, 2.0, 2.2, 1.75, i === 3 ? TINT.gold : TINT.grayT, [{ text: st[1], options: { bold: true, fontSize: 16, breakLine: true } }, { text: st[2], options: { fontSize: 13 } }], { valign: 'top', margin: [9, 9, 6, 38] });
    dot(s, x + 0.15, 2.12, 0.38, HX.navy, st[0]);
    if (i < 4) arrowR(s, x + 2.22, 2.875, 0.26, HX.gray);
  });
  box(s, 0.5, 4.05, 6.3, 2.6, TINT.blue);
  T(s, 'LAB NETWORK: internal bridge, no route out, no published ports', { x: 0.7, y: 4.15, w: 6.0, h: 0.3, fontSize: 11, bold: true, color: C.text2, charSpacing: 1 });
  boxT(s, 0.8, 4.65, 1.8, 1.0, { color: C.background1 }, [{ text: 'generator', options: { bold: true, breakLine: true } }, { text: 'attacker or client script', options: { fontSize: 12 } }], { fontSize: 14, align: 'center' });
  arrowR(s, 2.65, 5.15, 0.55, HX.red);
  boxT(s, 3.25, 4.65, 1.6, 1.0, { color: C.background1 }, [{ text: 'victim', options: { bold: true, breakLine: true } }, { text: 'real server', options: { fontSize: 12 } }], { fontSize: 14, align: 'center' });
  boxT(s, 5.0, 4.65, 1.6, 1.0, { color: C.background1 }, [{ text: 'capture', options: { bold: true, breakLine: true } }, { text: 'tcpdump sidecar', options: { fontSize: 12 } }], { fontSize: 14, align: 'center' });
  T(s, 'Checks and documents run in containers with no network at all; the host needs only Docker.', { x: 0.8, y: 5.85, w: 5.8, h: 0.6, fontSize: 12, color: C.text2 });
  [['29', 'lab templates: FTP, HTTP payloads, port scan, Samba AD, Mirai, LOIC, C2…'], ['3×', 'isolation checked: before start, while running, at teardown'], ['Every', 'trace carries its exact command, image digests and file hashes']].forEach((st, i) => {
    const y = 4.05 + i * 0.88;
    T(s, st[0], { x: 7.15, y, w: 1.4, h: 0.75, fontSize: 30, bold: true, color: C.text2, valign: 'middle' });
    T(s, st[1], { x: 8.6, y, w: 4.25, h: 0.75, fontSize: 13, valign: 'middle' });
  });
  s.addNotes('CyberLab is a sister skill (montimage-projects/cyberlab) that SecRuleGen depends on for test traffic. You tell it what a trace must show, for example five failed FTP logins within 60 seconds. It maps the attack to its standards (CVE, CWE, CAPEC, ATT&CK), each checked at its official source, which gives the lab a documented method. It builds the smallest lab: one real victim server, one generator, and a tcpdump sidecar, on an internal Docker network with no route out. Every count and window in the claim becomes a tshark expectation in expect.json; a trace that fails is rejected. What comes back is the pcap, a provenance file with the exact command, image digests and hashes, and a human-readable trace document.\nWhy it matters: public pcaps rarely match a rule\'s threshold or variant, running attack tools on a workstation can reach real hosts, and "this pcap shows a brute force" is otherwise an unchecked assumption.\nSource: cyberlab README.md.');
}

// ===== 8. CyberLab fit
{
  const s = content('How we do it', 'How CyberLab fits into SecRuleGen');
  boxT(s, 0.5, 1.3, 2.7, 2.3, { color: C.text2 }, [{ text: 'Rule generator', options: { bold: true, fontSize: 17, breakLine: true } }, { text: 'Step 4: are the fields decoded on real traffic?', options: { fontSize: 13, breakLine: true } }, { text: 'Step 6: test and improve', options: { fontSize: 13 } }], { color: C.background1 });
  arrowR(s, 3.25, 2.1, 0.75, HX.blue); arrowL(s, 3.25, 2.8, 0.75, HX.mmt);
  T(s, 'request', { x: 3.2, y: 1.75, w: 0.85, h: 0.3, fontSize: 11, color: C.text2, align: 'center' });
  T(s, 'traces', { x: 3.2, y: 2.9, w: 0.85, h: 0.3, fontSize: 11, color: C.text2, align: 'center' });
  [['Attack traces', 'one per variant, real tool where possible'], ['Benign traces', 'same server, normal use'], ['Default benign set + look-alikes', '12 scenarios: keep-alives, CDN DNS, SNI-less TLS…'], ['Capture profiles', 'bad checksums, pcapng: same verdict?']].forEach((k, i) => {
    const x = 4.1 + (i % 2) * 2.7, y = 1.3 + Math.floor(i / 2) * 1.2;
    boxT(s, x, y, 2.55, 1.08, TINT.gold, [{ text: k[0], options: { bold: true, fontSize: 14, breakLine: true } }, { text: k[1], options: { fontSize: 12 } }], { valign: 'top' });
  });
  arrowR(s, 9.5, 2.45, 0.45, HX.gray);
  boxT(s, 10.0, 1.3, 2.85, 2.3, TINT.grayT, [{ text: 'Replay', options: { bold: true, fontSize: 17, breakLine: true } }, { text: 'in MMT, Snort and Suricata containers: fire on attack, silent on benign', options: { fontSize: 13 } }]);
  label(s, 'GREW WITH THE EXPERIMENTS', 0.5, 3.95, 6, C.accent1);
  T(s, bullets(['Benchmark attacks: SFuzz, Saddam SSDP, THC-SSL-DOS, ARP MitM, RTP video injection, Mirai telnet', 'US26 techniques: Samba AD domain controller (DCSync, PsExec), LOIC, HOIC, DNS fast flux, C2 over HTTP, SMTP, FTP, TFTP, SNMP', 'A benign-noise library for false-positive tests']), { x: 0.5, y: 4.3, w: 6.0, h: 2.4, fontSize: 13, paraSpaceAfter: 6 });
  label(s, 'STILL LIMITED', 6.85, 3.95, 6, C.accent5);
  T(s, bullets(['Stand-ins, not the real products (nginx for Danfoss, a mock OCI server for BroadWorks)', 'Some tools re-implemented from source (LOIC, SFuzz), not run', 'Docker network quirks: overlapping fragments dropped', 'A lab bug (all-zero TLS random) became a rule constant once']), { x: 6.85, y: 4.3, w: 6.0, h: 2.4, fontSize: 13, paraSpaceAfter: 6 });
  s.addNotes('Where CyberLab plugs in. At Step 4 the generator asks for a capture to prove MMT-DPI really decodes the fields the rule needs; at Step 6 it asks for the test traces. CyberLab returns four kinds of traffic: attack traces per variant, benign traces on the same server, a default benign set plus look-alike scenarios (12 benign-noise modes such as Windows keep-alives, CDN-style DNS, SNI-less TLS), and capture profiles (bad checksums, pcapng) to check the verdict does not depend on capture details. The engines then replay them.\nIt grew with the experiments: templates now cover the benchmark attacks (SFuzz, Saddam, THC-SSL-DOS, ARP MitM, RTP injection, Mirai) and the US26 techniques (a Samba 4.19 AD domain controller with impacket for DCSync and PsExec, LOIC, HOIC, DNS fast flux, C2 over HTTP, mail, file transfer, SNMP).\nIt is still limited: labs are often stand-ins for the real product, some tools are re-implemented from source rather than run, the Docker bridge drops overlapping fragments (so the rule-25 review had to use crafted traces), and once a lab bug produced an all-zero TLS random that a rule then matched. That is work to do on CyberLab too.\nSources: cyberlab README; examples/2026-11-18-e2e-v160-cyberlab-rerun; examples/2026-11-25-review-rule25-frag-ipid0-fn; CHANGELOG (#132).');
}

// ===== 9. Gates
{
  const s = content('How we do it', 'What "tested" means: COMPLETE has to be earned');
  const gates = ['Compiles with -Werror, lint passes', 'Runs clean under valgrind', 'MMT-DPI really decodes the fields on real traces', 'Fires on attack traces (lab captures with provenance)', 'Silent on benign traces and benign look-alikes', 'Threshold and time-window boundaries tested', 'Whole check suite: no new failures (regression)', 'Rule explains attack, signal, sources, ATT&CK / CVE ids', 'Headless runner re-checks a reported COMPLETE', 'Recorded runs: counts replayed outside the model'];
  gates.forEach((g, i) => {
    const y = 1.3 + i * 0.5;
    dot(s, 0.5, y + 0.04, 0.34, i < 8 ? HX.navy : HX.gray, String(i + 1), { fontSize: 12 });
    T(s, g, { x: 1.0, y, w: 6.8, h: 0.42, fontSize: 15, valign: 'middle' });
  });
  T(s, 'Gates 1–8 run in every skill run; 9–10 are extra checks on headless (secrulegen) and recorded runs.', { x: 0.5, y: 6.35, w: 7.4, h: 0.35, fontSize: 12, italic: true, color: C.text2 });
  boxT(s, 8.3, 1.3, 4.55, 1.3, { color: C.text2 }, [{ text: 'COMPLETE', options: { bold: true, fontSize: 18, breakLine: true, charSpacing: 2 } }, { text: 'every check passed, native DPI fields, real lab traffic', options: { fontSize: 14 } }], { color: C.background1 });
  boxT(s, 8.3, 2.75, 4.55, 1.6, TINT.gold, [{ text: 'PARTIAL', options: { bold: true, fontSize: 18, breakLine: true, charSpacing: 2 } }, { text: 'works, but a variant or false-positive case is untested, a DPI workaround was needed, or only crafted traffic', options: { fontSize: 14 } }]);
  boxT(s, 8.3, 4.5, 4.55, 1.15, { color: C.accent5, transparency: 80 }, [{ text: 'BLOCKED', options: { bold: true, fontSize: 18, breakLine: true, charSpacing: 2 } }, { text: 'DPI gap with no workaround, or never compiled within 5 loops', options: { fontSize: 14 } }]);
  T(s, 'Most runs end PARTIAL by design: limits are declared, not hidden. The reviewer adds WONT_FIX when no fix can be proven.', { x: 8.3, y: 5.8, w: 4.55, h: 0.8, fontSize: 13, color: C.text2 });
  s.addNotes('What do we mean by tested? Gates 1 to 7 run inside the test loop: compile with warnings as errors, valgrind, the DPI really extracts the fields on real traffic, fires on attack captures, silent on benign ones and look-alikes, thresholds and windows probed at the boundary, and the whole existing check suite still passes. Gate 8 checks the agent\'s explanation: every rule must explain the attack and the signal with sources, verified by a script. Gates 9 and 10 sit outside the skill: the secrulegen runner re-checks a reported COMPLETE (mmt-rule-generator, since issue 70), and for recorded runs we replay the counts outside the model.\nStatus: COMPLETE needs everything, native DPI fields and real lab traffic. PARTIAL means something is unproven. BLOCKED means a DPI gap or a rule that never compiled. Most runs end PARTIAL on purpose.\nSources: skills/mmt-rule-generator/SKILL.md, references/final-report.md.');
}

// ===== 10. Worked example
{
  const s = content('How we do it', 'Example: one sentence in, a tested rule out');
  label(s, 'INPUT', 0.5, 1.3, 2, C.accent1);
  boxT(s, 0.5, 1.62, 4.25, 1.45, TINT.grayT, 'T1110.001 — password guessing against an FTP server: many failed logins (530 replies) from one client within a short time', { fontSize: 15, italic: true });
  label(s, 'OUTPUT: RULE 230 (MMT XML, SIMPLIFIED)', 0.5, 3.25, 4.25, C.accent1);
  boxT(s, 0.5, 3.57, 4.25, 1.75, { color: HX.dark }, [
    { text: 'event 1: FTP reply == 530', options: { breakLine: true } }, { text: 'THEN x4, each within 60 s:', options: { breakLine: true } },
    { text: '  530, same server → same client', options: { breakLine: true } }, { text: 'AND whole burst <= 60 s', options: { breakLine: true } }, { text: '  (embedded C check)', options: {} }],
    { fontFace: 'Courier New', fontSize: 13, color: C.background1 });
  [['8 min', 'run time'], ['70', 'tool calls'], ['2', 'design loops']].forEach((st, i) => {
    const x = 0.5 + i * 1.42;
    T(s, st[0], { x, y: 5.5, w: 1.35, h: 0.5, fontSize: 24, bold: true, color: C.text2 });
    T(s, st[1], { x, y: 6.0, w: 1.35, h: 0.3, fontSize: 12, color: C.text2 });
  });
  const o = chartBase(); const lab = ['Attack: 1 guess per connection', 'Attack: 3 guesses per connection', 'Benign: one good login', 'Benign: a typo, then login'];
  Object.assign(o, { x: 5.05, y: 1.25, w: 7.8, h: 3.5, barDir: 'col', barGrouping: 'clustered', chartColors: [HX.gray, HX.mmt], title: 'Lab captures (CyberLab, ProFTPD victim)', showValue: true, dataLabelPosition: 'outEnd', valAxisMaxVal: 10, valAxisMajorUnit: 2, objectName: 'ftp-chart' });
  o.altText = 'Column chart: failed FTP logins (530 replies) and rule 230 alerts per lab capture. Attack, 1 guess per connection: 8 failures, 4 alerts. Attack, 3 guesses per connection: 9 failures, 5 alerts. Benign, one good login: 0 failures, 0 alerts. Benign, a typo then a login: 1 failure, 0 alerts.';
  s.addChart(pres.charts.BAR, [{ name: 'Failed logins (530 replies)', labels: lab, values: [8, 9, 0, 1] }, { name: 'Rule 230 alerts', labels: lab, values: [4, 5, 0, 0] }], o);
  [['Threshold', '4 failures → 0 alerts', '5 failures → 1 alert'], ['Time window', 'burst over 57 s → 4 alerts', 'burst over 61 s → 0'], ['Regression', '0 failing of 36 before', '0 failing of 38 after']].forEach((c, i) => {
    const x = 5.05 + i * 2.65;
    box(s, x, 4.95, 2.5, 1.45, TINT.blue);
    T(s, [{ text: c[0], options: { bold: true, fontSize: 15, color: C.text2, breakLine: true } }, { text: c[1], options: { fontSize: 13, breakLine: true } }, { text: c[2], options: { fontSize: 13 } }], { x: x + 0.15, y: 5.07, w: 2.25, h: 1.25 });
  });
  s.addNotes('A real unattended run, kept as a playbook. Input: one ATT&CK id plus a sentence naming the protocol and the observable. In 8 minutes and 70 tool calls, Claude Sonnet 5.5 built a CyberLab mission with a ProFTPD victim, captured four traces and wrote rule 230: five 530 replies from the same server to the same client within 60 s.\nChart: 8 and 9 failed logins give 4 and 5 alerts (N failures give N minus 4, windows overlap); the two benign captures stay silent. Boundary tests: 4 failures give no alert, 5 give one; a burst stretched to 57 s alerts, 61 s does not. Testing the window found a real bug in the first draft (nested THEN windows let a burst span about 120 s), so the agent added an explicit 60 s check. Regression stayed clean.\nLimits: the threshold is an assumption; slow guessing and spraying are not detected.\nSource: examples/2026-11-26-secrulegen-ftp-password-guessing/.');
}

// ===== 11. Timeline
pres.addSection({ title: 'Experiments' });
{
  const s = content('Experiments', 'Three weeks, 31 experiment bundles, 4 public benchmarks');
  const X = (d) => 0.7 + (d - 16) / 20 * 11.9;
  s.addShape(pres.shapes.LINE, { x: 0.7, y: 3.1, w: 11.9, h: 0, line: { color: HX.navy, width: 2 }, objectName: 'timeline' });
  [16, 20, 24, 28, 32, 36].forEach((d) => s.addShape(pres.shapes.LINE, { x: X(d), y: 3.03, w: 0, h: 0.14, line: { color: HX.navy, width: 1.5 }, objectName: nm('tick') }));
  [[16, 'Nov 16'], [24, 'Nov 24'], [28, 'Nov 28'], [32, 'Dec 2'], [36, 'Dec 6']].forEach(([d, l]) => T(s, l, { x: X(d) - 0.5, y: 3.2, w: 1.0, h: 0.25, fontSize: 11, color: C.text2, align: 'center' }));
  [
    { d: 18, up: true, x: 0.5, w: 3.1, title: 'CVE rules & conversions', body: 'Danfoss, BroadWorks, phpAfterShell, Cisco Expressway · Snort → MMT, Suricata → MMT', hot: false },
    { d: 19, up: false, x: 1.3, w: 3.0, title: 'Exp. 1 · TII-SSRC-23', body: '32 pcaps, 3 engines, flow-level scoring', hot: true },
    { d: 24.5, up: true, x: 3.95, w: 3.0, title: 'Rule reviews', body: '10 reviews of existing rules + triage of 94 rules', hot: false },
    { d: 27.5, up: false, x: 5.55, w: 3.0, title: 'Headless runs', body: '5 with Claude, 1 with a local model on vLLM', hot: false },
    { d: 32, up: true, x: 7.3, w: 5.55, title: 'Exp. 2 Kitsune · Exp. 3 CIC-IDS2017 · Exp. 4 ATT&CK US26', body: 'plus host-tagging and learn-then-detect patterns, US26 batch 2, engine limits', hot: true },
  ].forEach((c) => {
    const y = c.up ? 1.3 : 3.6, h = 1.35;
    box(s, c.x, y, c.w, h, c.hot ? TINT.gold : TINT.grayT);
    T(s, [{ text: c.title, options: { bold: true, fontSize: 15, color: C.text2, breakLine: true } }, { text: c.body, options: { fontSize: 13 } }], { x: c.x + 0.15, y: y + 0.12, w: c.w - 0.3, h: h - 0.2 });
    dot(s, X(c.d) - 0.09, 3.01, 0.18, c.hot ? HX.mmt : HX.navy);
  });
  [['≈340', 'rules generated across 3 engines'], ['4', 'public datasets vs their published baselines'], ['43.6 M', 'packets replayed in one benchmark'], ['10', 'reviews of existing MMT rules']].forEach((x0, i) => {
    const x = 0.5 + i * 3.15;
    T(s, x0[0], { x, y: 5.2, w: 2.9, h: 0.75, fontSize: 40, bold: true, color: C.text2, valign: 'bottom' });
    T(s, x0[1], { x, y: 6.0, w: 2.8, h: 0.6, fontSize: 13 });
  });
  s.addNotes('Every experiment is a dated bundle in examples/ with its rules, traffic, scripts and report: 31 bundles in three weeks. The four public benchmarks, numbered as in the next slides: Experiment 1 TII-SSRC-23 (19 Nov), Experiment 2 Kitsune, Experiment 3 CIC-IDS2017, Experiment 4 ATT&CK US26 (2 to 5 Dec).\nFor each benchmark the next slides show: what the dataset is, what the paper reported as its baseline, what we got, and what to read with care.\nThe rule count (105 MMT properties and 238 Snort or Suricata alerting rules, counted per engine folder) excludes review fixes, experiment and template rules, flowbits helpers, converter inputs and documentation excerpts.');
}

function expSlide(o) {
  const s = content('Experiments', o.title);
  box(s, 0.5, 1.25, 3.75, 2.8, TINT.grayT);
  label(s, 'THE DATASET', 0.7, 1.38, 3.4, C.accent1);
  T(s, bullets(o.dataset), { x: 0.7, y: 1.72, w: 3.4, h: 2.25, fontSize: 12, paraSpaceAfter: 4 });
  box(s, 0.5, 4.2, 3.75, 2.5, { color: C.accent4, transparency: 82 });
  label(s, 'THE PAPER\'S BASELINE', 0.7, 4.33, 3.4, C.text2);
  T(s, bullets(o.baseline), { x: 0.7, y: 4.67, w: 3.4, h: 1.95, fontSize: 12, paraSpaceAfter: 4 });
  o.chart(s, { x: 4.45, y: 1.2, w: 5.25, h: 4.75 });
  T(s, o.caption, { x: 4.45, y: 6.0, w: 5.25, h: 0.75, fontSize: 10, color: C.text2 });
  box(s, 9.9, 1.25, 2.95, 2.8, TINT.blue);
  label(s, 'OUR OUTCOME', 10.1, 1.38, 2.6, C.accent1);
  T(s, bullets(o.outcome), { x: 10.1, y: 1.72, w: 2.6, h: 2.25, fontSize: 12, paraSpaceAfter: 4 });
  box(s, 9.9, 4.2, 2.95, 2.5, TINT.gold);
  label(s, 'READ WITH CARE', 10.1, 4.33, 2.6, C.text2);
  T(s, bullets(o.care), { x: 10.1, y: 4.67, w: 2.6, h: 1.95, fontSize: 12, paraSpaceAfter: 4 });
  s.addNotes(o.notes);
  return s;
}

expSlide({
  title: 'Experiment 1 · TII-SSRC-23: IoT attacks, three engines (in-sample)',
  dataset: ['Technology Innovation Institute, Abu Dhabi (Herzalla et al., 2023)', '32 pcaps, 26 GB, 43.6 M packets', 'DoS ×12, brute force ×5, scans, Mirai ×8, plus benign audio, video, text', '8.66 M flows labelled by CICFlowMeter'],
  baseline: ['Machine-learning classifiers on 75 flow features', 'Binary F1 from 57.9 (SVM) to 98.8 (XGBoost)', 'No rule baseline in the paper: we added ET Open + Snort community rules'],
  chart: (s, p) => {
    const o = chartBase(); const lab = ['DoS (12)', 'Brute force (5)', 'Info gathering', 'Mirai (8)'];
    Object.assign(o, p, { barDir: 'col', barGrouping: 'clustered', chartColors: [HX.snort, HX.suri, HX.mmt], title: 'Our flow-level recall vs the dataset\'s labels', showValue: true, dataLabelPosition: 'outEnd', dataLabelFormatCode: '0.00', dataLabelFontSize: 9, valAxisMaxVal: 1.1, valAxisMinVal: 0, valAxisMajorUnit: 0.2, valAxisLabelFormatCode: '0.0', objectName: 'tii-chart' });
    o.altText = 'Column chart: flow-level recall per attack class for Snort 3, Suricata 7 and MMT. DoS: 1.00, 1.00, 1.00. Brute force: 0.99, 0.88, 1.00. Information gathering: 1.00, 0.42, 1.00. Mirai: 0.99, 0.69, 0.92.';
    s.addChart(pres.charts.BAR, [{ name: 'Snort 3', labels: lab, values: [1.000, 0.988, 0.998, 0.986] }, { name: 'Suricata 7', labels: lab, values: [1.000, 0.877, 0.422, 0.687] }, { name: 'MMT', labels: lab, values: [1.000, 1.000, 1.000, 0.916] }], o);
  },
  caption: 'Full captures. MMT gets host-pair credit for incident alerts. Source: examples/2026-11-19-tii-ssrc-23/report-full.md',
  outcome: ['Attack recall: Snort 0.998, MMT 0.997, Suricata 0.701', 'Benign flows flagged: MMT 0, Suricata 0, Snort 284 (one rule)', 'Public rules: 0 of 12 flood types'],
  care: ['In-sample: rules designed on the first 300k packets', 'Our recall is not the paper\'s F1', 'MMT strict-tuple recall: 0.008', 'Early skill version (19 Nov)'],
  notes: 'Experiment 1. TII-SSRC-23 is a 2023 IoT intrusion dataset from the Technology Innovation Institute: 32 captures, 26 GB, 43.6 million packets, labelled per flow by CICFlowMeter, with DoS, brute force, information gathering and Mirai attacks and several benign traffic types.\nThe paper\'s baseline is machine learning on 75 flow features: binary F1 from 57.9 (SVM) to 98.8 (XGBoost). It has no rule baseline, so we added curated ET Open and Snort community rules: they caught brute force and scans cleanly but none of the 12 generic flood types.\nOur outcome: overall attack recall 0.998 for Snort, 0.997 for MMT, 0.701 for Suricata; zero benign flows flagged by MMT and Suricata; Snort\'s 284 come from one approximate MAC-flood rule.\nRead with care: this is in-sample, the rules were designed on the first 300,000 packets of each capture (a held-out range only shows they keep firing); recall is not the paper\'s F1, so the comparison is indicative; MMT\'s recall depends on crediting its incident alerts to the whole host pair (0.008 with strict tuples); and this ran on the first version of the skills.'
});

expSlide({
  title: 'Experiment 2 · Kitsune: surveillance-camera network attacks',
  dataset: ['Ben-Gurion University (Mirsky et al., NDSS 2018)', 'IP-camera video surveillance network + an IoT network', '9 captures, 21 M packets, labelled per packet', 'Scans, fuzzing, MitM, floods, Mirai botnet'],
  baseline: ['Suricata + ET rules (2017): AUC ≈ 0.50 on 8 of 9 attacks, 0.73 on SSL renegotiation', 'Kitsune autoencoder (ML): AUC 0.58 to 0.99995'],
  chart: (s, p) => {
    const o = chartBase(); const lab = ['OS Scan', 'SSDP Flood', 'Video Inj.', 'Wiretap', 'Mirai', 'SSL Reneg.', 'SYN DoS', 'ARP MitM', 'Fuzzing'];
    Object.assign(o, p, { barDir: 'col', barGrouping: 'clustered', chartColors: [HX.mmt, HX.gray, HX.blue], title: 'Binary AUC per attack (0.5 = chance)', valAxisMinVal: 0, valAxisMaxVal: 1, valAxisMajorUnit: 0.25, valAxisLabelFormatCode: '0.00', catAxisLabelFontSize: 9, catAxisLabelRotate: 0, barGapWidthPct: 40, objectName: 'kitsune-chart' });
    o.altText = 'Column chart: binary AUC per attack, where 0.5 is chance. Our best engine: OS Scan 0.999, SSDP Flood 1.000, Video Injection 0.862, Wiretap 0.704, Mirai 0.519, and 0.500 on SSL Renegotiation, SYN DoS, ARP MitM and Fuzzing. Suricata with ET rules (paper): about 0.50 on every attack but SSL Renegotiation (0.73). Kitsune ML (paper): 0.58 (ARP MitM) to 0.99995 (Fuzzing).';
    s.addChart(pres.charts.BAR, [
      { name: 'Ours (best engine)', labels: lab, values: [0.999, 1.000, 0.862, 0.704, 0.519, 0.500, 0.500, 0.500, 0.500] },
      { name: 'Suricata + ET (paper)', labels: lab, values: [0.50001, 0.50001, 0.5006, 0.5, 0.50046, 0.73159, 0.50003, 0.50001, 0.5] },
      { name: 'Kitsune ML (paper)', labels: lab, values: [0.948, 0.9998, 0.854, 0.882, 0.999, 0.974, 0.950, 0.584, 0.99995] }], o);
  },
  caption: 'AUC = (TPR + 1 − FPR) / 2. Ours = best engine and attribution per attack. Source: examples/2026-12-02-kitsune/report.md',
  outcome: ['Written blind: rules for 8 of 9 attacks (MMT), 6 of 9 (Snort, Suricata)', 'OS Scan 0.999, SSDP Flood 1.000, Video Injection 0.862', 'Other attacks ≤ 0.52, like ET Open 2026'],
  care: ['Labels mark consequences, not attack packets', 'The paper\'s 2017 ET ruleset is lost: current ET used', 'Early skill version (2 Dec)'],
  notes: 'Experiment 2. Kitsune (NDSS 2018, Ben-Gurion University) compares a signature IDS with an anomaly-detection neural network on nine attacks against an IP-camera video surveillance network and an IoT network: 21 million packets, labelled per packet.\nThe paper\'s baseline: Suricata with Emerging Threats rules of 2017 scores AUC about 0.50 on eight attacks and 0.73 on SSL renegotiation; Kitsune itself scores 0.58 to 0.99995.\nOur rules were written blind from the attack descriptions. Where the attack is visible on the wire we win clearly: OS Scan 0.999 (carried mostly by generic SYN and port-scan rules) and SSDP Flood 1.000 against 0.50; MMT reaches 0.862 on Video Injection, but at a strict FPR of 0.275 (0.816 per host pair at FPR 0.0003). We lose on SSL renegotiation. Elsewhere every signature engine stays near 0.5.\nRead with care: the labels mark the consequence of the attack, not its packets (no ARP packet is labelled in ARP MitM, the SYN DoS capture holds 25 SYNs, the fuzzer sent UDP while our writers assumed HTTP); the paper\'s 2017 ET ruleset could not be found, so we re-ran today\'s ET Open, about four times larger; and this ran before the labelling and tool-mode checks were added.'
});

expSlide({
  title: 'Experiment 3 · CIC-IDS2017 Thursday: web attacks and infiltration',
  dataset: ['Canadian Institute for Cybersecurity (Sharafaldin et al., 2018)', 'Thursday 6 July 2017: web brute force, XSS, SQL injection, infiltration', '9.3 M packets, 458,968 flows', 'Original labels + CNS2022 corrected labels'],
  baseline: ['Asad, Adhikari & Gashi (IJIS 2024)', 'Snort, 2017 rules: sensitivity ≈ 0.77, specificity ≈ 0.95', 'Suricata + ET: ≈ 0.86 / ≈ 0.95'],
  chart: (s, p) => {
    const o = chartBase(); const lab = ['Asad: Snort (2017)', 'Asad: Suricata (2017)', 'Ours: Snort 3, original', 'Ours: Suricata, original', 'Ours: Snort 3, CNS2022', 'Ours: Suricata, CNS2022', 'ET Open 2026, CNS2022'];
    Object.assign(o, p, { barDir: 'bar', barGrouping: 'clustered', chartColors: [HX.blue, HX.mmt], title: 'Sensitivity and specificity per flow', showValue: true, dataLabelPosition: 'outEnd', dataLabelFormatCode: '0.00#', dataLabelFontSize: 9, valAxisMaxVal: 1.15, valAxisMinVal: 0, valAxisMajorUnit: 0.2, valAxisLabelFormatCode: '0.0', catAxisOrientation: 'maxMin', catAxisLabelFontSize: 10, barGapWidthPct: 40, objectName: 'cic-chart' });
    o.altText = 'Bar chart: sensitivity and specificity per flow. Asad, Snort 2017 rules: 0.77 and 0.955. Asad, Suricata 2017: 0.86 and 0.95. Ours on the original labels: Snort 3 0.98 and 0.85, Suricata 0.98 and 0.85. Ours on CNS2022 labels: Snort 3 0.96 and 0.994, Suricata 0.97 and 0.994. ET Open 2026 on CNS2022: 0.002 and 0.997.';
    s.addChart(pres.charts.BAR, [{ name: 'Sensitivity', labels: lab, values: [0.77, 0.86, 0.9779, 0.9779, 0.9616, 0.9743, 0.0021] }, { name: 'Specificity', labels: lab, values: [0.955, 0.9495, 0.8485, 0.8463, 0.9940, 0.9936, 0.9973] }], o);
  },
  caption: 'Asad values read from his figures (≈). Ours on original labels: host-pair attribution; on CNS2022: strict 5-tuple. Source: examples/2026-12-03-cic-ids2017/report.md',
  outcome: ['41 rules written blind (10 MMT, 18 Snort, 13 Suricata)', 'CNS2022: 0.96–0.97 sensitivity at 0.994 specificity', 'Without the portscan: 0.74 vs ET 0.30', 'Missed: Windows Meterpreter stages'],
  care: ['No attribution reproduces Asad\'s numbers: his mapping is not stated', 'Original labels call the portscan benign', 'Asad used paid rules + IP blacklists'],
  notes: 'Experiment 3. CIC-IDS2017 is the Canadian Institute for Cybersecurity\'s widely used dataset; we took Thursday 6 July 2017 as Asad et al. did: web brute force, XSS, SQL injection and infiltration, 9.3 million packets and 458,968 flows. Two label sets: the original, and the CNS2022 corrected labels by Liu, Engelen et al.\nBaseline: Asad, Adhikari and Gashi (IJIS 2024) report Snort with 2017 rules at sensitivity about 0.77 and specificity about 0.95, and Suricata with ET at about 0.86 and 0.95.\nOur 41 rules were written blind from the public attack description. On the original labels with host-pair attribution, ours reach 0.98 sensitivity at 0.85 specificity; on the corrected CNS2022 labels with strict attribution, 0.96 to 0.97 at 0.994. Today\'s ET Open reaches 0.002, because most malicious flows are an internal portscan its scan rules ignore. Without the portscan ours drop to 0.74 against ET\'s 0.30. We missed the Windows Meterpreter stages that ET catches.\nRead with care: Asad does not say how he maps alerts to flows, and no mapping we tried reproduces both of his numbers; the original labels call the internal portscan benign, which is why our specificity there is 0.85; and he used 2017 to 2020 Subscribed rules plus IP blacklists, which we could not re-run.'
});

expSlide({
  title: 'Experiment 4 · ATT&CK Enterprise US26: one technique per pcap',
  dataset: ['University of Seville (Muñoz-Calle et al., Computers & Security 2027)', 'ATT&CK Enterprise techniques, 110 attack pcaps', 'Only 6 pcaps are published', 'Benign: CSE-CIC-IDS2018 (we used 4.26 M flows of it)'],
  baseline: ['Snort 2 with 6 rulesets (RS1–RS6)', 'Detection: up to 110 of 110 pcaps (RS5)', 'False-positive rate per flow: 4.31% to 12.04%'],
  chart: (s, p) => {
    const o = chartBase(); const lab = ['Ours: MMT  (0.7)', 'Ours: Suricata 7  (415)', 'Ours: Snort 3  (11,200)', 'ET Open default  (135,000)', 'ET Open max  (376,400)'];
    Object.assign(o, p, { barDir: 'bar', barGrouping: 'clustered', chartColors: [HX.blue, HX.blue, HX.blue, HX.gray, HX.gray], title: 'Benign flows flagged per million (log scale)', showLegend: false, showValue: false, valAxisLogScaleBase: 10, valAxisMinVal: 0.01, valAxisMaxVal: 1000000, valAxisLabelFormatCode: '[<1]0.0#;#,##0', valAxisLabelRotate: 0, catAxisOrientation: 'maxMin', catAxisLabelFontSize: 10, objectName: 'us26-chart' });
    o.altText = 'Bar chart, log scale: benign flows flagged per million. Ours: MMT 0.7, Suricata 7 415, Snort 3 11,200. ET Open default 135,000, ET Open max 376,400.';
    s.addChart(pres.charts.BAR, [{ name: 'Benign flows flagged per million', labels: lab, values: [0.7, 415, 11200, 135000, 376400] }], o);
  },
  caption: 'Pilot rules on the CSE-CIC-IDS2018 benign subset. The paper\'s Table 5 range is 43,100 to 120,400 per million, on the full set. Source: examples/2026-12-02-attack-us26/report.md',
  outcome: ['Pilot: 3 of 6 pcaps per engine (ET 5/6, 6/6)', 'False alarms 12× to 190,000× fewer than ET default', 'Batch 2: 143 rules, 21 techniques, waiting for the pcaps'],
  care: ['2 of the 6 pcaps do not hold the attack their metadata names', 'Subset is noisier for ET than the paper\'s full set', 'The paper\'s frozen rulesets are not published'],
  notes: 'Experiment 4. NetworkEnterprise-US26 (University of Seville, Computers & Security 2027) maps ATT&CK Enterprise techniques to network captures: 110 attack pcaps, with CSE-CIC-IDS2018 as the benign set. The published archive holds only 6 of the 110 pcaps.\nThe paper\'s baseline is Snort 2 with six rulesets: detection is counted per pcap (any alert), up to 110 of 110 for RS5, with a per-flow false-positive rate from 4.31% to 12.04%.\nOur outcome on the 6-pcap pilot: each engine detects 3 of 6 (the union 4), against 5 and 6 for today\'s ET Open; on 4.26 million benign flows we flag 0.7 (MMT), 415 (Suricata) and 11,200 (Snort, almost all one keep-alive rule) per million, against 135,000 and 376,400 for ET. Batch 2 adds 143 rules for 21 techniques and 41 captures, with low false-positive rates (MMT 0.0000167, Snort 0.000167, Suricata 0.00928), but cannot be scored until the authors publish the pcaps.\nRead with care: two of the six pcaps do not contain the attack their metadata names (they are CIC-IDS2018 captures); our benign subset is one day and noisier for ET than the paper\'s full set; and the paper\'s frozen rule sets are not in the archive.'
});

{
  const s = content('Experiments', 'Every experiment turned into a new check in the skills');
  label(s, 'WHAT AN EXPERIMENT SHOWED', 0.5, 1.25, 5.6, C.accent5);
  label(s, 'WHAT THE SKILLS DO NOW', 6.95, 1.25, 5.9, C.accent1);
  [
    ['CVE rules tested only on hand-crafted packets', 'Real lab captures from CyberLab with provenance: BroadWorks rule catches 21 of 21 lab variants'],
    ['Exp. 1 rules were designed on the dataset they were scored on', 'Later benchmarks written blind from public descriptions; no rule change after scoring'],
    ['Deployed rules (stock and our own 309, 313) fired on live traffic', 'Reviewer skill: reproduce, fix, recall guard and regression diff (10 reviews)'],
    ['A local model reported COMPLETE for a copy of stock rule 77', 'The runner re-checks every COMPLETE; token cap and timeout per model call'],
    ['Exp. 2 labels mark consequences; the fuzzer used UDP, not HTTP', 'Check how a dataset labels traffic first; list every mode of a named tool from its source'],
    ['Heuristic rules passed lab tests, then flagged 0.2–10% of benign flows', 'Grade each rule\'s strength; test heuristics on benign look-alike traffic'],
  ].forEach((r, i) => {
    const y = 1.6 + i * 0.8;
    boxT(s, 0.5, y, 5.65, 0.7, TINT.red, r[0], { fontSize: 14 });
    arrowR(s, 6.25, y + 0.35, 0.6, HX.gray);
    boxT(s, 6.95, y, 5.9, 0.7, TINT.blue, r[1], { fontSize: 14 });
  });
  T(s, 'mmt-rule-generator went from v1.5 to v1.19 in three weeks, backed by 440 automated tests.', { x: 0.5, y: 6.5, w: 12.3, h: 0.35, fontSize: 13, italic: true, color: C.text2 });
  s.addNotes('How we improved: every experiment finding became a check in the skills, recorded in the CHANGELOG with the experiment behind it.\n1. The first CVE runs tested on hand-crafted packets; version 1.6.0 moved to CyberLab captures, and the BroadWorks rerun caught 21 of 21 lab variants.\n2. Experiment 1 was in-sample; from Kitsune on, writers worked blind, with no rule change after scoring.\n3. Rules deployed with MMT on real networks, stock ones and our own 309 and 313, fired on ordinary traffic (issue 48): the reviewer skill.\n4. A local model claimed COMPLETE for a rewrite of rule 77: the runner now re-checks (issue 70), and model calls have caps and timeouts (68).\n5. Kitsune: labelling check before choosing the rule shape (97) and tool modes from source (99).\n6. US26 batch 3: strength grades and look-alike tests (131). Also from batch 3: constants must come from the tool\'s source (132). Batch-3 figures come from the CHANGELOG; batch 3 has no bundle yet.');
}

pres.addSection({ title: 'Discussion' });
{
  const s = content('Discussion', 'Verification and validation: what we can show today');
  [
    ['VERIFIED', 'by machine, on every run', HX.navy, ['Compile, lint and valgrind on every rule', 'Fires on attack traces, silent on benign ones', 'Whole check suite: no regressions', 'Alert counts replayed outside the model (recorded runs)', 'arm64 rerun of a benchmark: identical verdicts']],
    ['VALIDATED', 'against real, public data', HX.mmt, ['4 public datasets vs their papers\' baselines', 'Scored on each dataset\'s own labels', 'Rules written blind in experiments 2–4', 'False positives on 4.26 M benign flows', 'Held-out packet ranges still fire (Exp. 1)']],
  ].forEach((c, i) => {
    const x = 0.5 + i * 6.25;
    box(s, x, 1.25, 6.1, 3.75, TINT.grayT);
    dot(s, x + 0.25, 1.45, 0.36, c[2]);
    T(s, [{ text: c[0], options: { bold: true, fontSize: 16, color: C.text2, charSpacing: 2, breakLine: true } }, { text: c[1], options: { fontSize: 12, color: C.text2 } }], { x: x + 0.75, y: 1.4, w: 5.0, h: 0.6 });
    T(s, bullets(c[3]), { x: x + 0.25, y: 2.2, w: 5.6, h: 2.7, fontSize: 17, paraSpaceAfter: 9 });
  });
  box(s, 0.5, 5.25, 12.35, 1.45, { color: HX.navy });
  T(s, 'FOR DISCUSSION', { x: 0.75, y: 5.35, w: 4, h: 0.3, fontSize: 12, bold: true, color: HX.gold, charSpacing: 2 });
  ['How much evidence is enough to deploy a rule?', 'Who owns thresholds: site policy or the agent?', 'Which count do we report: packets, flows or incidents?'].forEach((q, i) => {
    T(s, q, { x: 0.75 + i * 4.05, y: 5.75, w: 3.8, h: 0.8, fontSize: 15, color: C.background1, bold: true });
  });
  s.addNotes('Separate two things. VERIFIED is what machines check on every run: compile, lint, valgrind, fires on attack traces and stays silent on benign ones, the regression suite; for recorded runs an independent replay of the counts; and a benchmark rerun on arm64 reproduced identical verdicts.\nVALIDATED is evidence against real public data: four datasets compared with their papers, scored on the datasets\' own labels, rules written blind in experiments 2 to 4, false positives on 4.26 million benign flows, and held-out packets in experiment 1.\nThe next slide lists why these numbers still need care.');
}

{
  const s = content('Discussion', 'Limits: why our numbers need care');
  [
    ['Paper numbers are a shaky baseline', 'Kitsune\'s 2017 ET ruleset is lost, Asad\'s alert-to-flow mapping is not stated, US26 rulesets are unpublished'],
    ['Apples vs bananas', 'MMT alerts once per incident, Snort and Suricata per packet, papers score flows or pcaps: MMT recall 0.008 strict vs 0.997 per host pair'],
    ['Datasets are not ground truth', 'CIC-IDS2017 labels call a portscan benign; Kitsune labels consequences; 2 of 6 US26 pcaps lack the named attack'],
    ['CyberLab traffic has limits too', 'Stand-in servers, re-implemented tools, Docker quirks: it needs work as much as the rules do'],
    ['Same agent writes rule and test', 'A shared wrong assumption passes every gate (the fuzzer was assumed HTTP; it used UDP)'],
    ['Experiments 1–2 ran on early skills', 'Before most checks of slide 16; rerunning them now may change the numbers'],
    ['Thresholds are assumptions', '5 failed logins in 60 s has no site policy behind it'],
    ['One run per input', 'Model output varies between runs; no repeated-run statistics yet'],
  ].forEach((l, i) => {
    const x = 0.5 + (i % 4) * 3.1, y = 1.25 + Math.floor(i / 4) * 2.75;
    box(s, x, y, 2.95, 2.55, i < 6 ? TINT.gold : TINT.grayT);
    dot(s, x + 0.2, y + 0.2, 0.4, HX.navy, String(i + 1), { fontSize: 14 });
    T(s, l[0], { x: x + 0.72, y: y + 0.15, w: 2.1, h: 0.75, fontSize: 15, bold: true, color: C.text2, valign: 'middle' });
    T(s, l[1], { x: x + 0.2, y: y + 1.0, w: 2.6, h: 1.45, fontSize: 12 });
  });
  s.addNotes('Eight reasons to read the numbers with care.\n1. The paper numbers are not always a good baseline: Kitsune\'s 2017 ET ruleset no longer exists, so we compare with today\'s ET; Asad does not state how he maps alerts to flows; US26\'s frozen rulesets are not published.\n2. Apples and bananas: MMT sees a flow and fires an alert differently from Snort and Suricata (one alert per incident versus one per packet), and the papers score flows, packets or whole pcaps, sometimes with ML metrics like F1 or AUC. The same MMT alerts give recall 0.008 strictly and 0.997 per host pair.\n3. The datasets themselves are not always accurate: CIC-IDS2017\'s original labels call an internal portscan benign; Kitsune labels the consequence of an attack; two of the six US26 pcaps do not contain the attack their metadata names.\n4. The traffic we generate with CyberLab has its own limits (stand-ins, re-implemented tools, Docker quirks), and needs work as much as the rules.\n5. The same agent writes the rule and its test traffic, so a shared wrong assumption can pass every gate.\n6. Experiments 1 and 2 ran on the first versions of the skills, before most of the checks on slide 16; rerunning them now may change the numbers.\n7. Thresholds are assumptions without a site policy.\n8. One run per input; model output varies.');
}

{
  const s = content('Discussion', 'Conclusion: it works, and trust needs more evidence');
  box(s, 0.5, 1.25, 5.95, 4.3, TINT.blue);
  label(s, 'IT WORKS', 0.75, 1.42, 5, C.accent1);
  T(s, bullets(['One sentence → a tested rule in minutes, with its evidence', '≈340 rules for MMT, Snort and Suricata across 31 experiments', 'On public datasets: high recall where the attack is visible; far fewer false alarms than ET Open on US26', 'Each experiment made the skills stricter']), { x: 0.75, y: 1.85, w: 5.5, h: 3.6, fontSize: 17, paraSpaceAfter: 10 });
  box(s, 6.9, 1.25, 5.95, 4.3, TINT.gold);
  label(s, 'TO INCREASE TRUST', 7.15, 1.42, 5, C.text2);
  T(s, bullets(['More tests on open datasets with verified labels and published, re-runnable baselines', 'Rerun experiments 1–2 with the current skills', 'Score US26 batch 2 once the 104 pcaps are published', 'Improve CyberLab fidelity: real tools and real products', 'Agree on one scoring unit (packet, flow or incident) before comparing']), { x: 7.15, y: 1.85, w: 5.5, h: 3.6, fontSize: 17, paraSpaceAfter: 10 });
  boxT(s, 0.5, 5.8, 12.35, 0.85, { color: HX.navy }, 'The approach works. Next: more open datasets with verified results, so the comparison is fair and repeatable.', { fontSize: 17, bold: true, color: C.background1, align: 'center' });
  s.addNotes('Conclusion. It works: one sentence turns into a tested rule with its evidence in minutes; we produced about 340 rules for three engines across 31 experiments; on public datasets the rules reach high recall where the attack is visible on the wire, and far fewer false alarms than ET Open on US26 (on CIC-IDS2017 ET has slightly fewer); and each experiment made the skills stricter.\nBut there is work to do to increase trust in the results: more tests on open datasets with verified labels and baselines we can re-run ourselves; rerun experiments 1 and 2 with the current skills; score US26 batch 2 when the missing captures are published; make CyberLab traffic more faithful (real tools and real products instead of stand-ins); and agree on one scoring unit before comparing engines and papers.');
}

{
  const s = pres.addSlide({ masterName: 'CLOSING_DARK', sectionTitle: 'Discussion' });
  s.addText('Thank you for your attention!', { placeholder: 'title' });
  T(s, 'Questions and discussion', { x: 0.6, y: 2.45, w: 7, h: 0.5, fontSize: 22, color: HX.gold });
  [['Montimage', 'www.montimage.eu'], ['Luong NGUYEN', 'luong.nguyen@montimage.eu'], ['Code', 'github.com/montimage-projects/security-rule-generator'], ['Test traffic', 'github.com/montimage-projects/cyberlab']].forEach((r, i) => {
    const y = 3.5 + i * 0.7;
    dot(s, 0.6, y + 0.07, 0.3, HX.light);
    T(s, [{ text: r[0] + '   ', options: { bold: true, color: C.background1 } }, { text: r[1], options: { color: HX.sub } }], { x: 1.1, y, w: 7.0, h: 0.45, fontSize: 16, valign: 'middle' });
  });
  s.addNotes('Thank you. Every number in this deck traces to a file in the repository (mostly bundles in examples/, plus docs/live-runs.md and the CHANGELOG); the notes of each slide name it.');
}

(async () => { await pres.writeFile({ fileName: OUT }); await applyTheme(OUT, THEME); console.log('wrote', OUT); })().catch((e) => { console.error(e); process.exit(1); });
