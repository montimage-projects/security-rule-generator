import type * as React from "react";
import { ArrowRight, ArrowUpRight, CircleAlert, FileSearch, FlaskConical, GitCompareArrows, ListChecks, PenLine, SearchCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { CaseStudyNav } from "@/components/CaseStudyNav";
import { CodeBlock } from "@/components/CodeBlock";
import { Layout, Section } from "@/components/Layout";
import { Rich } from "@/components/Rich";
import { EXAMPLES_URL, REPO_URL } from "@/lib/site";
import { cn } from "@/lib/utils";
import { OWN_RULES, ownHit as ownFired } from "@/lib/attack-us26";
import data from "@/generated/attack-us26.json";

// Every result on this page is generated from examples/2026-12-02-attack-us26/evidence/ (the pilot) and
// examples/2026-12-05-attack-us26-batch2/ (the Batch 2 section) by scripts/build-attack-us26-data.mjs (detection.csv, scores.csv, table4_compare.csv, fp/*.csv,
// captures.tsv, runs/*/*/counts.tsv). Typed by hand: the paper's Table 4 cells and Table 5 rows
// (Muñoz-Calle et al., Computers & Security 172, 2027, as quoted in report.md and issue #91), the
// CSE-CIC-IDS2018 schedule slots (report.md section 5), and which rule was written for which pcap
// (report.md section 3). Only aggregate results are shown: the dataset is CC BY-NC-ND 4.0.

const RUN = "2026-12-02-attack-us26";
const RUN_URL = EXAMPLES_URL + "/" + RUN;
const blob = (f: string) => REPO_URL + "/blob/main/examples/" + RUN + "/" + f;
const DATA_URL = "https://idus.us.es/handle/11441/188391";
const DATA_DOI = "https://doi.org/10.12795/11441/188391";
const PAPER_URL = "https://www.sciencedirect.com/science/article/pii/S0167404826003652";
const CIC_URL = "https://www.unb.ca/cic/datasets/ids-2018.html";
const LICENSE_URL = "https://creativecommons.org/licenses/by-nc-nd/4.0/";

type RuleDir = "mmt-rules" | "rules" | "rules-suricata";
const href = (dir: RuleDir, file: string) => "catalog.html#" + (RUN + "-" + dir + "-" + file).replace(/[^a-zA-Z0-9]+/g, "-").toLowerCase();

// The paper's figures. Table 4: incident-level detection per technique over all of the technique's
// pcaps (● every pcap, ○ none, k/n partly), RS1–RS6. Table 5: false positives on the full
// CSE-CIC-IDS2018 benign set (78 694 206 flows); RS2 and RS5 are the rows our ET re-runs stand in for.
const PAPER_BENIGN_FLOWS = 78694206;
const PAPER_PCAPS = 110;
const RS = ["RS1", "RS2", "RS3", "RS4", "RS5", "RS6"];
const RS_NAME: Record<string, string> = {
  RS1: "Talos Registered (15 684 rules)",
  RS2: "ET Open (36 658)",
  RS3: "RS1 ∪ RS2",
  RS4: "Talos Registered max (53 465)",
  RS5: "ET Open max (64 762)",
  RS6: "RS4 ∪ RS5",
};
const TABLE4: Record<string, string[]> = {
  T1046: ["2/3", "●", "●", "●", "●", "●"],
  T1190: ["4/5", "●", "●", "●", "●", "●"],
  T1203: ["●", "●", "●", "●", "●", "●"],
  T1210: ["2/3", "1/3", "2/3", "●", "●", "●"],
  T1498: ["3/8", "2/8", "3/8", "●", "●", "●"],
};
const TABLE5 = [
  { id: "RS2", label: "Paper RS2 (ET Open), full set", fpAlertsRaw: 5500009, sids: 71, fpFlows: 4719941, fpr: 0.06, tpr: "51/110", fttarFlow: 1033.99, fttarRaw: 417.33, gm: 0.6602 },
  { id: "RS5", label: "Paper RS5 (ET Open max), full set", fpAlertsRaw: 14539188, sids: 229, fpFlows: 6115454, fpr: 0.0777, tpr: "110/110", fttarFlow: 67.75, fttarRaw: 39.53, gm: 0.9604 },
];

// One entry per pilot pcap, in the report's order. own: the rule ids written for that pcap
// (src/lib/attack-us26.ts, from report.md section 3). slot: the CSE-CIC-IDS2018 attack slot its time window falls in (report.md
// section 5, from the CIC schedule). holds: what the pcap was found to contain, checked after scoring.
const CAPS: { id: string; label: string; own: { mmt: string[]; snort: string[]; suricata: string[] }; slot: string; holds: string; matches: boolean }[] = [
  {
    id: "T1046-Network_Service_Discovery1",
    label: "T1046 Network Service Discovery",
    own: OWN_RULES["T1046-Network_Service_Discovery1"],
    slot: "Infiltration, 01-03",
    holds: "No scan: two TCP sessions from the Infiltration day. ET fires on a Metasploit bind payload and an EXE download.",
    matches: false,
  },
  {
    id: "T1190-Exploit_Public-Facing_Application-HTTP1",
    label: "T1190 SQL injection (DVWA)",
    own: OWN_RULES["T1190-Exploit_Public-Facing_Application-HTTP1"],
    slot: "SQL Injection, 22-02 and 23-02",
    holds: "SQL injection against DVWA, as labelled.",
    matches: true,
  },
  {
    id: "T1203-Exploitation_for_Client_Execution",
    label: "T1203 “Botnet attack” (Ares)",
    own: OWN_RULES["T1203-Exploitation_for_Client_Execution"],
    slot: "Brute Force-XSS, 22-02 and 23-02",
    holds: "CIC-IDS2018's cross-site scripting attack, not the Ares botnet. Only XSS rules fire, ours and ET's.",
    matches: false,
  },
  {
    id: "T1210-Exploitation_of_Remote_Services-HTTP",
    label: "T1210 web attacks (DVWA, Selenium)",
    own: OWN_RULES["T1210-Exploitation_of_Remote_Services-HTTP"],
    slot: "Brute Force-Web, 22-02 and 23-02",
    holds: "DVWA driven by Selenium, as labelled, but only a login brute force over POST.",
    matches: true,
  },
  {
    id: "T1498.001-Network_Denial_of_Service-HTTP",
    label: "T1498.001 HTTP flood (LOIC)",
    own: OWN_RULES["T1498.001-Network_Denial_of_Service-HTTP"],
    slot: "DDoS attacks-LOIC-HTTP, 20-02",
    holds: "The LOIC HTTP flood, as labelled.",
    matches: true,
  },
  {
    id: "T1498.001-Network_Denial_of_Service-TCP",
    label: "T1498.001 TCP flood (LOIC)",
    own: OWN_RULES["T1498.001-Network_Denial_of_Service-TCP"],
    slot: "DDOS-HOIC, 21-02",
    holds: "CIC-IDS2018's HOIC attack, an HTTP GET flood, not LOIC in TCP mode.",
    matches: false,
  },
];
// Both floods come from 10 attacker hosts (report.md section 1.2).
const FLOOD_ATTACKERS = 10;

const OURS = [
  { id: "snort", label: "Snort 3", dir: "rules" as RuleDir, key: "snort" as const },
  { id: "suricata", label: "Suricata 7", dir: "rules-suricata" as RuleDir, key: "suricata" as const },
  { id: "mmt", label: "mmt-security", dir: "mmt-rules" as RuleDir, key: "mmt" as const },
];
const ET = [
  { id: "et2-default", label: "ET Open default", short: "ET default", paper: "RS2" },
  { id: "et2-max", label: "ET Open max", short: "ET max", paper: "RS5" },
  { id: "et2-max-nodeleted", label: "ET max without deleted rules", short: "ET max, no deleted", paper: "RS5" },
  { id: "et-suricata", label: "ET Open on Suricata", short: "ET on Suricata", paper: "RS2" },
];
const LABEL: Record<string, string> = Object.fromEntries([...OURS, ...ET].map((r) => [r.id, r.label]));

// ---- helpers over the generated data
type Fired = Record<string, Record<string, { id: string; n: number }[]>>;
const fired = data.fired as Fired;
const firedOf = (rs: string, cap: string) => fired[rs]?.[cap] ?? [];
const det = (cap: string, rs: string) => data.detection.find((d) => d.capture === cap && d.ruleset === rs)!;
const capOf = (id: string) => data.captures.find((c) => c.name === id)!;
const fpOf = (rs: string) => data.fp.find((f) => f.ruleset === rs)!;
const N = data.captures.length;
const anyHit = (rs: string, cap: string) => det(cap, rs).detected;
const ownHit = (rs: "snort" | "suricata" | "mmt", c: (typeof CAPS)[number]) => ownFired(data.fired, rs, c.id);
const count = (f: (c: (typeof CAPS)[number]) => boolean) => CAPS.filter(f).length;
const ANY = Object.fromEntries([...OURS, ...ET].map((r) => [r.id, count((c) => anyHit(r.id, c.id))]));
const OWN = Object.fromEntries(OURS.map((r) => [r.id, count((c) => ownHit(r.key, c))]));
const UNION_ANY = count((c) => OURS.some((r) => anyHit(r.id, c.id)));
const UNION_OWN = count((c) => OURS.some((r) => ownHit(r.key, c)));
const TECHNIQUES = new Set(data.captures.map((c) => c.subtechnique || c.technique)).size;
const RULES_TOTAL = data.rules.mmt.length + data.rules.snort.length + data.rules.suricata.length;
const MISMATCH = CAPS.filter((c) => !c.matches).length;
const PAPER_SCALE = PAPER_BENIGN_FLOWS / data.benignFlows;

const int = (n: number) => Math.round(n).toLocaleString("en-US").replace(/,/g, " ");
const sig = (n: number, d = 3) => new Intl.NumberFormat("en-US", { maximumSignificantDigits: d, useGrouping: false }).format(n);
const ratio = (n: number) => (n >= 100 ? int(n) : sig(n));
const recall = (v: number) => (v === 0 ? "0" : v >= 0.01 ? v.toFixed(3) : sig(v, 1));
const pct = (n: number) => (100 * n).toFixed(1) + " %";
const frac = (n: number) => n + "/" + N;
const NUM = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"];
const word = (n: number) => NUM[n] ?? String(n);
// Capture time window at UTC−4, the offset report.md section 5 uses to match the CIC-IDS2018 schedule.
const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const at = (ts: number) => {
  const d = new Date((ts - 4 * 3600) * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return DAYS[d.getUTCDay()] + " " + p(d.getUTCDate()) + "-" + p(d.getUTCMonth() + 1) + " " + p(d.getUTCHours()) + ":" + p(d.getUTCMinutes());
};
const ruleFiles = (key: "mmt" | "snort" | "suricata", ids: string[]) => data.rules[key].filter((f) => ids.includes(f.split(".")[0]));
const sidRow = (rs: string, sid: string) => data.fpSids.find((s) => s.ruleset === rs && s.sid === sid);

// ---- derived sentences
const ours3 = OURS.map((r) => fpOf(r.id));
const etDef = fpOf("et2-default");
const etMax = fpOf("et2-max");
const snortTop = data.fpSids.filter((s) => s.ruleset === "snort").sort((a, b) => b.fpFlows - a.fpFlows)[0];
const etTop = data.fpSids.filter((s) => s.ruleset === "et2-default").sort((a, b) => b.fpFlows - a.fpFlows)[0];
const sameAny = OURS.every((r) => ANY[r.id] === ANY.snort);
const HEADLINE =
  (sameAny ? "Each of our engines detects " + frac(ANY.snort) + " pilot pcaps, " : "Our engines detect " + OURS.map((r) => frac(ANY[r.id])).join(", ") + " pilot pcaps, ") +
  "the three together " + frac(UNION_ANY) + ". ET Open detects " + frac(ANY["et2-default"]) + " by default and " + frac(ANY["et2-max"]) + " at max.";
const httpFlood = capOf("T1498.001-Network_Denial_of_Service-HTTP");
const tcpFlood = capOf("T1498.001-Network_Denial_of_Service-TCP");
const httpRate = httpFlood.pPairs / (httpFlood.lastTs - httpFlood.firstTs) / FLOOD_ATTACKERS;
const hoicSessions = firedOf("et2-max", tcpFlood.name).find((x) => x.id === "2009219")?.n ?? 0;
const tcpRate = hoicSessions / (tcpFlood.lastTs - tcpFlood.firstTs) / FLOOD_ATTACKERS;
const xss = (rs: string) => firedOf(rs, "T1203-Exploitation_for_Client_Execution");

// ---- Batch 2 (examples/2026-12-05-attack-us26-batch2/): rules for captures the archive does not hold, so no
// detection is shown. Everything below comes from data.batch2 (selection.tsv, fp/*.csv, lab/shared/MANIFEST.tsv,
// refresh-diff.md and report.md section 4.1, read by scripts/build-attack-us26-data.mjs).
const RUN2 = "2026-12-05-attack-us26-batch2";
const RUN2_URL = EXAMPLES_URL + "/" + RUN2;
const blob2 = (f: string) => REPO_URL + "/blob/main/examples/" + RUN2 + "/" + f;
const B2 = data.batch2;
const B2N = B2.captures.length;
const B2_ENGINES = [
  { key: "mmt" as const, label: "mmt-security" },
  { key: "snort" as const, label: "Snort 3" },
  { key: "suricata" as const, label: "Suricata 7" },
];
const ENGINE_LABEL: Record<string, string> = { mmt: "mmt-security", snort: "Snort 3", suricata: "Suricata 7" };
const fp2Of = (rs: string) => B2.fp.find((f) => f.ruleset === rs)!;
const RS3_LABEL: Record<string, string> = { hit: "hit", miss: "miss", partial: "partial" };
const rs3Count = (s: string) => B2.captures.filter((c) => c.rs3 === s).length;
const b2Sids = (rs: string) => B2.fpSids.filter((s) => s.ruleset === rs);
const b2Sum = (rs: string, n: number) => b2Sids(rs).slice(0, n).reduce((a, s) => a + s.fpFlows, 0);
const fpr = (v: number) => (v >= 0.01 ? pct(v) : sig(100 * v, 2) + " %");
const list = (xs: string[]) => (xs.length < 2 ? xs.join("") : xs.slice(0, -1).join(", ") + " and " + xs[xs.length - 1]);

const STATS = [
  { v: N + " of " + data.datasetCaptures, k: "pcaps published", d: "the archive lists " + data.datasetCaptures + " captures but holds " + N + ", and none of the paper's Snort configurations" },
  { v: String(RULES_TOTAL), k: "rules written blind", d: data.rules.mmt.length + " mmt-security, " + data.rules.snort.length + " Snort 3 and " + data.rules.suricata.length + " Suricata 7, from each pcap's ATT&CK id and one-line description" },
  { v: frac(UNION_ANY), k: "pcaps detected", d: "by our three engines together, any alert; " + frac(UNION_OWN) + " by the rule written for that technique" },
  { v: (data.benignFlows / 1e6).toFixed(2) + "M", k: "benign flows replayed", d: "from " + fpOf("snort").pcaps + " CSE-CIC-IDS2018 host captures of one day, to measure false positives" },
];

const STEPS = [
  { icon: FileSearch, title: "Take the pcaps the archive holds", text: "The dataset labels each capture with an ATT&CK technique. Its archive holds " + N + " of the " + data.datasetCaptures + " captures, all extracted from CSE-CIC-IDS2018, covering " + word(TECHNIQUES) + " techniques. Every one was used." },
  { icon: PenLine, title: "Write rules from the label alone", text: "One agent per engine ran its generator skill, given only the technique id, the dataset's one-line attack and tool text, and the fact that the traffic comes from CSE-CIC-IDS2018. No traffic, no flow labels." },
  { icon: FlaskConical, title: "Test in the lab, never on the dataset", text: "Each writer tested on its own lab captures or crafted traces and states it never opened the dataset or any CSE-CIC-IDS2018 file. No rule changed after the first replay." },
  { icon: ListChecks, title: "Score the way the paper does", text: "A pcap is detected if any alert fires (the paper's Table 4 unit). Type-P flow recall is a second measure: strict recall needs the alert's 5-tuple inside the flow's time window, pair recall only the host pair." },
  { icon: GitCompareArrows, title: "Re-run the paper's baseline", text: "ET Open default and max on Snort 2.9.20, as stand-ins for the paper's RS2 and RS5, plus ET Open on Suricata 7. Same pcaps, same scorer. All runs were on Linux." },
  { icon: SearchCheck, title: "Measure false positives on benign traffic", text: "Every ruleset on a documented benign day of CSE-CIC-IDS2018, with the paper's metrics: FPR per flow, FTTAR (false alarms per true alarm) and GM." },
];

const CAVEATS = [
  "**" + N + " pcaps, " + word(TECHNIQUES) + " techniques scored.** No conclusion about the paper's 76 techniques follows. The captures made for the dataset itself, where the paper finds the real gaps in the default rule sets, are not published.",
  "**Batch 2 has no detection result.** Its rules for " + B2.techniques + " techniques and " + B2N + " captures were tested only on lab traffic and on the benign subset. Until the authors publish those captures, nothing on this page says whether they detect the dataset's attacks.",
  "**Metadata against content.** " + word(MISMATCH)[0].toUpperCase() + word(MISMATCH).slice(1) + " of the " + word(N) + " pcaps do not hold the attack their metadata names. The writers followed the metadata, as the fairness rule requires, so their rules target nmap scans, Ares and LOIC in TCP mode, which are not in the captures.",
  "**No frozen rule sets.** The ET baselines use ET Open of 2026-12-01, not the paper's April 2026 sets, which are not in the archive. Talos (RS1, RS4) was not run.",
  "**The benign subset is small.** One day of ten, department hosts only (none of the server hosts our web rules target), " + data.benignFlows.toLocaleString("en-US").replace(/,/g, " ") + " flows against the paper's " + int(PAPER_BENIGN_FLOWS) + ". Only FPR compares directly with Table 5.",
  "**mmt-security is a lower bound on the benign set.** It dropped " + int(fpOf("mmt").mmtDropped) + " reports of TCP payloads larger than its input buffer, so those payloads never reached the rules. The ones checked were TLS, which the HTTP rules would not match anyway.",
  "**Every rule is PARTIAL** by the skills' own standard. LOIC was re-implemented from its source by all three writers, and DVWA was stood in for by nginx in the Suricata and mmt-security labs.",
];

const REPRODUCE = [
  "# report.md section 8, verbatim. <repo> is your clone of this repository.",
  "# on lg-remote (Linux); never on macOS. Paths are the defaults in evidence/scripts/env.sh.",
  "mkdir -p ~/datasets/attack-us26 && cd ~/datasets/attack-us26",
  "curl -L -o NetworkEnterprise-US26.tar.gz \\",
  "  https://idus.us.es/server/api/core/bitstreams/a77a8ff5-2c7c-4735-8827-3833147f5d10/content",
  "sha256sum NetworkEnterprise-US26.tar.gz   # dbcfafe29332185182c2585ab5d1a3b4e13467ecfbeda08592422e491eba87cb",
  "tar xzf NetworkEnterprise-US26.tar.gz",
  "cd <repo>/examples/2026-12-02-attack-us26/evidence/scripts && . ./env.sh",
  "docker build -t attack-us26/snort2:2.9 -f snort2.Dockerfile .",
  "bash prep.sh                                  # captures.tsv, flows_profile.tsv",
  "bash et_prep.sh                               # ET Open baselines, Snort 2 conf -> evidence/et-open/",
  "bash build_mmt.sh                             # compile mmt-rules/*.xml",
  'tmux new -d -s att-base "PAR=2 bash run_all.sh et2-default et2-max et-suricata"',
  'tmux new -d -s att-ours "PAR=2 bash run_all.sh snort suricata mmt"',
  "bash score_all.sh                             # detection.csv, scores.csv, counts.tsv",
  'python3 -I table4.py "$ATT_EXP/detection.csv" > "$ATT_BUNDLE/evidence/table4_compare.csv"',
  "bash collect.sh                               # committable outputs into the bundle",
  "# benign subset (evidence/fp-subset/README.md): download, repair, verify, count flows",
  "ROOT=~/datasets/cic-ids2018-benign bash ../fp-subset/prepare_fp.sh all",
  'tmux new -d -s att-fp "PAR=6 bash fp_run.sh"  # 1,224 replays, about 60 min',
  "python3 -I fp_score.py                        # evidence/fp/{summary,per_sid,denominators}.csv",
].join("\n");

const LINK = "text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal";
const TH = "whitespace-nowrap px-4 py-3 font-medium";
const TD = "whitespace-nowrap px-4 py-3";
const MONO = "font-mono text-[13px] tabular-nums";

function Table({ caption, head, children, min = "52rem" }: { caption: string; head: React.ReactNode[]; children: React.ReactNode; min?: string }) {
  return (
    <div tabIndex={0} role="region" aria-label={caption} className="overflow-x-auto rounded-xl border border-line focus-visible:outline-offset-[-2px]">
      <table className="w-full text-left text-sm" style={{ minWidth: min }}>
        <caption className="sr-only">{caption}</caption>
        <thead className="bg-panel text-subtle">
          <tr>
            {head.map((h, i) => (
              <th key={i} scope="col" className={TH}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line">{children}</tbody>
      </table>
    </div>
  );
}

function More({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <details className="group mt-8">
      <summary className="inline-flex cursor-pointer list-none items-center gap-2 text-[15px] font-medium text-ink hover:text-white [&::-webkit-details-marker]:hidden">
        <span className="text-signal transition-transform group-open:rotate-90" aria-hidden>
          ›
        </span>
        {title}
      </summary>
      <div className="mt-5">{children}</div>
    </details>
  );
}

const Row = ({ name, children, strong }: { name: React.ReactNode; children: React.ReactNode; strong?: boolean }) => (
  <tr className="transition-colors hover:bg-panel/60">
    <th scope="row" className={cn("whitespace-nowrap px-4 py-3 text-ink/90", strong ? "font-semibold" : "font-normal")}>
      {name}
    </th>
    {children}
  </tr>
);

/** Detected or not, with strict Type-P recall: the paper's unit first, our finer measure second. */
function Hit({ rs, cap }: { rs: string; cap: string }) {
  const d = det(cap, rs);
  if (!d.detected) return <span className="text-[13px] text-subtle">no</span>;
  return (
    <span className="text-[13px] text-ink">
      yes <span className={cn(MONO, "text-muted")}>/ {recall(d.recallStrict)}</span>
    </span>
  );
}

function Paper({ v }: { v: string }) {
  return <span className={cn("font-mono text-[13px]", v === "●" ? "text-ink" : v === "○" ? "text-subtle" : "text-muted")}>{v}</span>;
}

function Sids({ rs, cap, max = 4 }: { rs: string; cap: string; max?: number }) {
  const f = [...firedOf(rs, cap)].sort((a, b) => b.n - a.n);
  if (!f.length) return <span className="text-subtle">none</span>;
  return (
    <>
      {f.slice(0, max).map((x) => (
        <div key={x.id}>
          {x.id} ×{int(x.n)}
        </div>
      ))}
      {f.length > max && <div className="text-subtle">+{f.length - max} more</div>}
    </>
  );
}

function Hero() {
  return (
    <div className="relative">
      <div className="bg-grid pointer-events-none absolute inset-0 -top-16" aria-hidden />
      <div className="relative mx-auto max-w-6xl px-4 pb-16 pt-16 sm:px-6 md:pt-24">
        <div className="animate-rise mb-6">
          <CaseStudyNav current="attack-us26" />
        </div>
        <p className="animate-rise text-sm font-medium text-signal">Case study · MITRE ATT&amp;CK NetworkEnterprise-US26</p>
        <h1 className="animate-rise mt-3 max-w-4xl font-display text-[clamp(2.4rem,5.6vw,4.2rem)] font-bold leading-[1] tracking-[-0.04em] text-balance">
          Rules from an ATT&amp;CK id, against a paper's Snort baseline
        </h1>
        <div className="animate-rise mt-6 max-w-2xl space-y-4 text-[17px] leading-relaxed text-muted text-pretty [animation-delay:120ms]">
          <p>
            The University of Seville's NetworkEnterprise-US26 dataset labels every capture with an ATT&amp;CK technique. Its{" "}
            <a href={PAPER_URL} className={LINK}>
              paper
            </a>{" "}
            (Muñoz-Calle, Estepa, Estepa and Díaz-Verdejo, <em>Computers &amp; Security</em>, 2027) measures what Snort with Talos and Emerging Threats rules detects per technique, and how many benign flows it flags. This run wrote rules for each published capture in mmt-security, Snort 3 and Suricata 7, from the technique id and its one-line description, and scored them the same way.
          </p>
        </div>
        <div role="note" className="animate-rise mt-8 flex max-w-3xl gap-3 rounded-xl border border-warn/50 bg-warn/5 p-5 [animation-delay:170ms]">
          <CircleAlert className="mt-0.5 size-5 shrink-0 text-warn" aria-hidden />
          <p className="text-[15px] leading-relaxed text-ink/90">
            <strong className="font-semibold text-warn">
              Pilot on {N} of {data.datasetCaptures} pcaps.
            </strong>{" "}
            The published archive holds only {N} of the dataset's {data.datasetCaptures} captures, and no <code className="font-mono text-[14px]">snort/</code> directory with the paper's rule sets. This covers {word(TECHNIQUES)} techniques. It is not the paper's benchmark, and {word(MISMATCH)} of the {word(N)} pcaps do not hold the attack their label names. Batch 2 adds rules for {B2N} more captures, which the archive does not hold, so they are{" "}
            <a href="#batch2" className={LINK}>
              not scored yet
            </a>
            .{" "}
            <a href="#gap" className={LINK}>
              What is missing
            </a>
          </p>
        </div>
        <div className="animate-rise mt-8 flex flex-wrap gap-3 [animation-delay:220ms]">
          <Button asChild size="lg">
            <a href="#results">
              See the results <ArrowRight />
            </a>
          </Button>
          <Button asChild size="lg" variant="outline">
            <a href={RUN_URL}>
              Run files on GitHub <ArrowUpRight />
            </a>
          </Button>
        </div>
        <dl className="animate-rise mt-14 grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-line bg-line sm:grid-cols-2 lg:grid-cols-4 [animation-delay:320ms]">
          {STATS.map((s) => (
            <div key={s.k} className="bg-ground p-5">
              <dt className="text-sm text-subtle">{s.k}</dt>
              <dd className="mt-2 font-display text-4xl font-bold tracking-[-0.04em] text-ink tabular-nums">{s.v}</dd>
              <dd className="mt-1 text-sm leading-snug text-muted">{s.d}</dd>
            </div>
          ))}
        </dl>
      </div>
    </div>
  );
}

function Gap() {
  const rows = [
    ["Captures listed", String(data.datasetCaptures) + " (76 techniques, 14 tactics)"],
    ["Captures published", N + ", all extracted from CSE-CIC-IDS2018"],
    ["Captures missing", String(data.datasetCaptures - N) + ", including every capture made for the dataset"],
    ["Flow labels", "all " + data.datasetCaptures + " flow CSVs are published"],
    ["Paper's Snort configs and frozen rule sets", "missing: the README lists a snort/ directory; the archive has none"],
  ];
  return (
    <Section id="gap" eyebrow="The dataset gap" title="The archive holds a fraction of the dataset" intro="NetworkEnterprise-US26 (University of Seville, 2026, CC BY-NC-ND 4.0) was downloaded from its DSpace item; that item has no other data file. Neither the paper's capture set nor its exact rule sets can be replayed from it.">
      <div className="mt-10 max-w-3xl">
        <Table caption="What the published NetworkEnterprise-US26 archive contains" head={["", "Published archive"]} min="32rem">
          {rows.map(([k, v]) => (
            <Row key={k} name={k}>
              <td className="px-4 py-3 text-[14px] text-muted">{v}</td>
            </Row>
          ))}
        </Table>
      </div>
      <p className="mt-3 max-w-3xl text-sm leading-relaxed text-subtle">The pilot scores the {N} available pcaps. Batch 2 wrote rules for {B2N} unpublished captures ({B2.techniques} techniques) and measured only their false positives. The full benchmark needs the remaining captures and the snort/ directory from the authors.</p>
    </Section>
  );
}

function Method() {
  return (
    <Section id="method" eyebrow="Setup and fairness" title="Six steps from an ATT&CK label to a score" intro="The fairness rule came first: no rule may be developed or tuned on the captures it is scored on." className="pt-0 md:pt-0">
      <ol className="mt-12 grid gap-px overflow-hidden rounded-xl border border-line bg-line md:grid-cols-2">
        {STEPS.map(({ icon: Icon, title, text }, i) => (
          <li key={title} className="flex gap-4 bg-ground p-6">
            <span className="inline-flex size-10 shrink-0 items-center justify-center rounded-lg border border-line-strong text-signal">
              <Icon className="size-5" aria-hidden />
            </span>
            <div>
              <p className="text-[15.5px] font-medium text-ink">
                <span className="mr-2 font-mono text-[13px] text-subtle">{String(i + 1).padStart(2, "0")}</span>
                {title}
              </p>
              <p className="mt-1.5 text-[15px] leading-relaxed text-muted">
                <Rich text={text} />
              </p>
            </div>
          </li>
        ))}
      </ol>
    </Section>
  );
}

function Captures() {
  return (
    <Section id="captures" eyebrow="The pilot" title={"The " + word(N) + " published captures"} intro="The metadata columns are the dataset's own text, which is all the rule writers were given. Type-P flows are the flows of the labelled technique; the paper's finer analysis and our recall figures count them." className="pt-0 md:pt-0">
      <div className="mt-10">
        <Table caption="Pilot captures: technique, dataset metadata, size and Type-P flows" head={["Capture", "Attack (metadata)", "Tool (metadata)", "Packets", "Type-P flow pairs"]} min="64rem">
          {CAPS.map((c) => {
            const d = capOf(c.id);
            return (
              <Row key={c.id} name={c.label}>
                <td className="min-w-[16rem] px-4 py-3 text-[13.5px] leading-snug text-muted">{d.attack}</td>
                <td className="min-w-[12rem] px-4 py-3 text-[13.5px] leading-snug text-muted">{d.tool}</td>
                <td className={cn(TD, MONO)}>{int(d.packets)}</td>
                <td className={cn(TD, MONO)}>
                  {int(d.pPairs)}
                  {d.labelRule !== "csv-type" && <span className="text-subtle"> (untyped, all P)</span>}
                </td>
              </Row>
            );
          })}
        </Table>
      </div>
      <p className="mt-3 text-sm leading-relaxed text-subtle">The two flood CSVs carry no Type value; every flow there runs between an attacker host and the victim's web port, so all count as P. The T1046 tool field (LOIC) fits neither the description nor the traffic, and was not given to the writers.</p>
    </Section>
  );
}

function Results() {
  return (
    <section id="results" className="scroll-mt-20 border-y border-line bg-panel/40">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6 md:py-28">
        <p className="mb-3 text-sm font-medium text-signal">Results</p>
        <h2 className="max-w-4xl font-display text-[clamp(1.9rem,4vw,2.9rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">{HEADLINE}</h2>
        <p className="mt-5 max-w-2xl text-[17px] leading-relaxed text-muted text-pretty">
          Each cell of ours reads <em>detected / strict Type-P recall</em>. The paper's cells cover <strong className="font-medium text-ink">all</strong> pcaps of the technique (● every pcap detected, ○ none, k/n partly); the pilot holds one or two of them. Read it with{" "}
          <a href="#contents" className={LINK}>
            what the pcaps contain
          </a>
          .
        </p>
        <div className="mt-10">
          <Table caption="Per-pcap detection: our rules, their union, the ET Open re-run and the paper's Table 4 cells" head={["Capture", "Snort 3", "Suricata 7", "mmt-security", "Ours, union", "ET default", "ET max", "Paper pcaps", ...RS.map((r) => "Paper " + r)]} min="88rem">
            {CAPS.map((c) => {
              const d = capOf(c.id);
              const tech = d.technique;
              const u = OURS.some((r) => anyHit(r.id, c.id));
              const paperN = data.table4.find((t) => t.technique === tech)?.paperPcaps;
              return (
                <Row key={c.id} name={c.label}>
                  {OURS.map((r) => (
                    <td key={r.id} className={TD}>
                      <Hit rs={r.id} cap={c.id} />
                    </td>
                  ))}
                  <td className={cn(TD, "text-[13px]", u ? "font-semibold text-signal" : "text-subtle")}>{u ? "yes" : "no"}</td>
                  {["et2-default", "et2-max"].map((rs) => (
                    <td key={rs} className={TD}>
                      <Hit rs={rs} cap={c.id} />
                    </td>
                  ))}
                  <td className={cn(TD, MONO, "text-muted")}>{paperN ?? "n/a"}</td>
                  {TABLE4[tech].map((v, i) => (
                    <td key={RS[i]} className={TD}>
                      <Paper v={v} />
                    </td>
                  ))}
                </Row>
              );
            })}
            <Row name="Detected, any alert" strong>
              {OURS.map((r) => (
                <td key={r.id} className={cn(TD, MONO, "font-semibold text-ink")}>
                  {frac(ANY[r.id])}
                </td>
              ))}
              <td className={cn(TD, MONO, "font-semibold text-signal")}>{frac(UNION_ANY)}</td>
              {["et2-default", "et2-max"].map((rs) => (
                <td key={rs} className={cn(TD, MONO, "font-semibold text-ink")}>
                  {frac(ANY[rs])}
                </td>
              ))}
              <td colSpan={7} className="px-4 py-3 text-[13px] text-subtle">
                Paper, all {PAPER_PCAPS} pcaps: RS2 51/110, RS5 110/110
              </td>
            </Row>
            <Row name="Detected by the technique's own rule" strong>
              {OURS.map((r) => (
                <td key={r.id} className={cn(TD, MONO, "font-semibold text-ink")}>
                  {frac(OWN[r.id])}
                </td>
              ))}
              <td className={cn(TD, MONO, "font-semibold text-signal")}>{frac(UNION_OWN)}</td>
              <td colSpan={9} className="px-4 py-3 text-[13px] text-subtle">
                The paper counts any alert; it does not split by rule.
              </td>
            </Row>
          </Table>
        </div>
        <p className="mt-3 text-sm leading-relaxed text-subtle">
          Paper rule sets: {RS.map((r) => r + " " + RS_NAME[r]).join("; ")}. "Paper pcaps" is the number of pcaps the paper has for that technique; the pilot holds one or two of them. ET default and ET max are our re-runs of ET Open on Snort 2.9.20, standing in for RS2 and RS5.
        </p>
        <More title="Rules that fired on each pcap, with alert counts">
          <Table caption="Alerts per rule on each pilot pcap" head={["Capture", ...OURS.map((r) => r.label), "ET default", "ET max"]} min="60rem">
            {CAPS.map((c) => (
              <Row key={c.id} name={c.label}>
                {[...OURS.map((r) => r.id), "et2-default", "et2-max"].map((rs) => (
                  <td key={rs} className="px-4 py-3 align-top font-mono text-[12px] leading-relaxed text-muted">
                    <Sids rs={rs} cap={c.id} />
                  </td>
                ))}
              </Row>
            ))}
          </Table>
          <p className="mt-3 text-sm text-subtle">
            Alerts of ours on a flow other than Type-P, or outside any flow: {int(OURS.reduce((n, r) => n + CAPS.reduce((m, c) => m + det(c.id, r.id).onNonP + det(c.id, r.id).offFlow, 0), 0))}.
          </p>
        </More>
      </div>
    </section>
  );
}

function OwnRule() {
  const t1210 = "T1210-Exploitation_of_Remote_Services-HTTP";
  const ownIds = CAPS.find((c) => c.id === t1210)!.own;
  const cards = [
    {
      k: "T1203 “Botnet attack”",
      v: "caught by our XSS rules",
      d: "Every alert on this pcap, in all three engines, comes from a cross-site scripting rule written for T1210: " + OURS.map((r) => xss(r.id).map((x) => x.id + " ×" + int(x.n)).join(", ")).join("; ") + ". No Ares rule fired. The pcap holds CIC-IDS2018's XSS attack, so this detects what is there, not the labelled technique.",
    },
    {
      k: "T1210 web attacks",
      v: OURS.filter((r) => ownHit(r.key, CAPS.find((c) => c.id === t1210)!)).map((r) => r.label).join(" and ") + " by brute force",
      d: "Only the login brute-force rules that read POST bodies fired (" + OURS.flatMap((r) => firedOf(r.id, t1210).filter((x) => ownIds[r.key].includes(x.id)).map((x) => x.id + " ×" + int(x.n))).join(", ") + "). Snort's brute-force rule reads GET query strings only and stayed silent. No XSS, command-injection or traversal rule fired: the pcap is a login brute force.",
    },
    {
      k: "T1498.001 HTTP flood",
      v: "one rule, in bursts",
      d: "Snort 1091051 (more than 50 SYNs per second from one source) fired " + int(firedOf("snort", httpFlood.name).find((x) => x.id === "1091051")?.n ?? 0) + " times. The flood averages about " + httpRate.toFixed(1) + " new connections per second per attacker, below the other rate rules' thresholds.",
    },
  ];
  return (
    <Section id="own-rule" eyebrow="Own rule or any alert" title={"Counted by the rule written for the technique: " + frac(UNION_OWN) + ", not " + frac(UNION_ANY)} intro="The paper's unit is any alert on the pcap, whichever rule raised it. That unit credits a detection even when the rule that fired was written for a different attack.">
      <div className="mt-10 grid gap-px overflow-hidden rounded-xl border border-line bg-line md:grid-cols-3">
        {cards.map((c) => (
          <div key={c.k} className="bg-ground p-5">
            <p className="text-sm text-subtle">{c.k}</p>
            <p className="mt-1.5 font-display text-xl font-semibold text-ink">{c.v}</p>
            <p className="mt-2 text-sm leading-snug text-muted">{c.d}</p>
          </div>
        ))}
      </div>
      <div className="mt-10">
        <Table caption="Detection by any alert and by the technique's own rule, per engine" head={["Capture", ...OURS.map((r) => r.label + ": any / own")]} min="44rem">
          {CAPS.map((c) => (
            <Row key={c.id} name={c.label}>
              {OURS.map((r) => {
                const a = anyHit(r.id, c.id);
                const o = ownHit(r.key, c);
                return (
                  <td key={r.id} className={cn(TD, "text-[13px]", a && !o ? "text-warn" : a ? "text-ink" : "text-subtle")}>
                    {a ? "yes" : "no"} / {o ? "yes" : "no"}
                  </td>
                );
              })}
            </Row>
          ))}
        </Table>
      </div>
      <p className="mt-3 text-sm leading-relaxed text-subtle">Orange: detected only by a rule written for another technique. The same applies to ET: its T1203 detection is the XSS rule 2009714, and its T1046 detection rests on a Metasploit payload signature, not a scan rule.</p>
    </Section>
  );
}

function Baseline() {
  return (
    <section id="baseline" className="scroll-mt-20 border-y border-line bg-panel/40">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6 md:py-24">
        <p className="mb-3 text-sm font-medium text-signal">Baseline check</p>
        <h2 className="max-w-3xl font-display text-[clamp(1.9rem,4vw,2.6rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">The ET Open re-run agrees with Table 4 wherever it can be checked</h2>
        <p className="mt-5 max-w-3xl text-[16px] leading-relaxed text-muted">
          Cells read <em>detected / strict Type-P recall</em>. Where the paper's cell is partial (k/n), the pilot result is consistent with it, but the paper does not say which pcaps were caught. The rule sets differ: ET Open of 2026-12-01, not the frozen April 2026 sets.
        </p>
        <div className="mt-8">
          <Table caption="ET Open re-runs per pilot pcap against the paper's RS2 and RS5 cells" head={["Capture", ...ET.map((r) => r.short), "Paper RS2 / RS5", "Check (RS2 / RS5)"]} min="72rem">
            {CAPS.map((c) => {
              const tech = capOf(c.id).technique;
              const chk = (rs: string) => data.table4.find((t) => t.technique === tech && t.ruleset === rs)?.check ?? "n/a";
              return (
                <Row key={c.id} name={c.label}>
                  {ET.map((r) => (
                    <td key={r.id} className={TD}>
                      <Hit rs={r.id} cap={c.id} />
                    </td>
                  ))}
                  <td className={TD}>
                    <Paper v={TABLE4[tech][1]} /> <span className="text-subtle">/</span> <Paper v={TABLE4[tech][4]} />
                  </td>
                  <td className={cn(TD, "text-[13px] text-muted")}>
                    {chk("et2-default")} / {chk("et2-max")}
                  </td>
                </Row>
              );
            })}
            <Row name="Detected" strong>
              {ET.map((r) => (
                <td key={r.id} className={cn(TD, MONO, "font-semibold text-ink")}>
                  {frac(ANY[r.id])}
                </td>
              ))}
              <td colSpan={2} />
            </Row>
          </Table>
        </div>
        <ul className="mt-8 grid gap-4 md:grid-cols-2">
          {[
            "**ET max's near-1.0 recall on the floods comes from two content-stripped stubs** in emerging-deleted.rules, 2009219 and 2009954, which match any HTTP 200 response. Without them (ET max, no deleted) TCP-flood strict recall is " + recall(det(tcpFlood.name, "et2-max-nodeleted").recallStrict) + ". The paper's RS5 is built the same way, so its detection may include such stubs.",
            "**ET default's flood detections are tool signatures**: " + firedOf("et2-default", httpFlood.name).map((x) => x.id + " ×" + int(x.n)).join(", ") + " on the HTTP flood (terse GET), " + firedOf("et2-default", tcpFlood.name).map((x) => x.id + " ×" + int(x.n)).join(", ") + " on the \"TCP\" flood (HOIC's user agent).",
          ].map((t) => (
            <li key={t} className="rounded-xl border border-line bg-panel p-6 text-[15px] leading-relaxed text-muted">
              <Rich text={t} />
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

function FalsePositives() {
  const rows = [...OURS.map((r) => r.id), "et2-default", "et2-max", "et2-max-nodeleted", "et-suricata"].map(fpOf);
  const cells = (f: (typeof rows)[number]) => [int(f.fpAlertsRaw), String(f.sids), int(f.fpFlows), sig(f.fpr), f.tpDetected + "/" + f.tpCaptures, ratio(f.fttarFlow), ratio(f.fttarRaw), f.gm.toFixed(4)];
  // Same denominator for every ruleset, so the ratio of FP flows is the ratio of FPRs, without the
  // rounding of the stored FPR. Shown at two significant digits.
  const times = ours3.map((f) => etDef.fpFlows / f.fpFlows);
  const lo = Number(sig(Math.min(...times), 2));
  const hi = Number(sig(Math.max(...times), 2));
  return (
    <Section id="false-positives" eyebrow="False positives" title={"On this benign subset our rules flag " + int(lo) + "× to " + int(hi) + "× fewer flows than ET Open default"} intro={<>CSE-CIC-IDS2018, Wednesday 14-02-2018: {fpOf("snort").pcaps} per-host captures of the department subnets, {int(fpOf("snort").packets)} packets, {int(data.benignFlows)} one-way flows. That day's only attacks target a server host outside the subset, so every alert here is a false positive, as in the paper.</>}>
      <div className="mt-10">
        <Table caption="False positives on the benign subset: FPR, FTTAR and GM per ruleset, with the paper's Table 5 rows" head={["Ruleset", "Raw FP alerts", "SIDs", "FP flows", "FPR", "TPR (pcaps)", "FTTAR flow", "FTTAR raw", "GM"]} min="60rem">
          {rows.map((f) => (
            <Row key={f.ruleset} name={LABEL[f.ruleset] + (OURS.some((r) => r.id === f.ruleset) ? " (ours)" : "")}>
              {cells(f).map((v, i) => (
                <td key={i} className={cn(TD, MONO, i === 3 && OURS.some((r) => r.id === f.ruleset) ? "font-semibold text-signal" : "text-muted")}>
                  {v}
                </td>
              ))}
            </Row>
          ))}
          {TABLE5.map((p) => (
            <Row key={p.id} name={<em className="text-muted">{p.label}</em>}>
              {[int(p.fpAlertsRaw), String(p.sids), int(p.fpFlows), sig(p.fpr), p.tpr, String(p.fttarFlow), String(p.fttarRaw), String(p.gm)].map((v, i) => (
                <td key={i} className={cn(TD, MONO, "italic text-subtle")}>
                  {v}
                </td>
              ))}
            </Row>
          ))}
        </Table>
      </div>
      <p className="mt-3 text-sm leading-relaxed text-subtle">FPR = FP flows / benign flows. TPR = pilot pcaps detected / {N} (paper: / {PAPER_PCAPS}). GM = √(TPR × (1 − FPR)). FTTAR = false alarms per true alarm, on flow-correlated or raw alerts. Italic rows: the paper's Table 5 on its full {int(PAPER_BENIGN_FLOWS)}-flow benign set.</p>
      <ul className="mt-10 max-w-4xl space-y-4">
        {[
          "**FPR is the comparable figure; FTTAR is not.** FP comes from 1/" + PAPER_SCALE.toFixed(2) + " of the paper's benign flows and TP from " + N + " pcaps, not " + PAPER_PCAPS + ". At paper scale Snort 3's raw FTTAR would be about " + int(fpOf("snort").fttarRawPaperScale) + ", the same order as ET default's " + int(etDef.fttarRawPaperScale) + "; Suricata's " + sig(fpOf("suricata").fttarRawPaperScale) + " and mmt-security's " + sig(fpOf("mmt").fttarRawPaperScale) + " stay low.",
          "**Snort 3's false positives are one rule.** " + snortTop.sid + " (non-HTTP first data segment to a web port, written for the TCP flood) raised " + int(snortTop.fpAlerts) + " of " + int(fpOf("snort").fpAlertsRaw) + " alerts and " + int(snortTop.fpFlows) + " of " + int(fpOf("snort").fpFlows) + " FP flows, on Windows TCP keep-alive probes. It was not changed after evaluation; that would break the fairness rule.",
          "**This subset is noisier for ET than the paper's full set.** ET default flags " + pct(etDef.fpr) + " of flows here against RS2's 6.0 %, ET max " + pct(etMax.fpr) + " against RS5's 7.8 %. One ET rule, " + etTop.sid + " (RDP response to an external host), accounts for " + int(etTop.fpFlows) + " FP flows, " + pct(etTop.fpFlows / data.benignFlows) + " of the subset. So \"fewer than ET\" means fewer on this subset.",
          "**GM is held down by different things.** Ours (about " + ours3.map((f) => f.gm.toFixed(2)).filter((v, i, a) => a.indexOf(v) === i).join("–") + ") by TPR, " + ANY.snort + " of " + N + " pcaps; ET's (" + sig(Math.min(etDef.gm, etMax.gm), 2) + "–" + sig(Math.max(etDef.gm, etMax.gm), 2) + ") by FPR. ET max's low FTTAR of " + sig(etMax.fttarFlow) + " comes from the deleted stubs firing on every HTTP 200 in the floods, not from precision.",
        ].map((c) => (
          <li key={c} className="flex gap-3 text-[15.5px] leading-relaxed text-muted">
            <CircleAlert className="mt-1 size-4 shrink-0 text-warn" aria-hidden />
            <span>
              <Rich text={c} />
            </span>
          </li>
        ))}
      </ul>
      <More title="False positives per rule of ours, and ET's three noisiest rules">
        <Table caption="False-positive alerts and flows per rule on the benign subset" head={["Ruleset", "Rule", "FP alerts", "FP flows", "Captures with alerts"]} min="40rem">
          {data.fpSids.map((s) => (
            <Row key={s.ruleset + s.sid} name={LABEL[s.ruleset]}>
              <td className={cn(TD, MONO)}>{s.sid}</td>
              <td className={cn(TD, MONO, "text-muted")}>{int(s.fpAlerts)}</td>
              <td className={cn(TD, MONO, "text-muted")}>{int(s.fpFlows)}</td>
              <td className={cn(TD, MONO, "text-muted")}>
                {s.captures} of {fpOf(s.ruleset).pcaps}
              </td>
            </Row>
          ))}
        </Table>
        <p className="mt-3 text-sm text-subtle">{sidRow("suricata", "1092002") ? "Suricata 1092002 and Snort 1091001 (closed-port reset bursts, written for T1046) fire on clients retrying HTTPS to a host that resets every SYN." : ""}</p>
      </More>
    </Section>
  );
}

function Contents() {
  return (
    <section id="contents" className="scroll-mt-20 border-y border-line bg-panel/40">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6 md:py-24">
        <p className="mb-3 text-sm font-medium text-signal">Why the misses</p>
        <h2 className="max-w-3xl font-display text-[clamp(1.9rem,4vw,2.6rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">
          {word(MISMATCH)[0].toUpperCase() + word(MISMATCH).slice(1)} of the {word(N)} pcaps do not hold the attack their metadata names
        </h2>
        <p className="mt-5 max-w-3xl text-[16px] leading-relaxed text-muted">
          Checked after the scores were final; no rule changed afterwards. Two independent signals agree: the signatures that fire, ours and ET's, and the capture time windows, which at UTC−4 fall inside slots of the{" "}
          <a href={CIC_URL} className={LINK}>
            CSE-CIC-IDS2018 attack schedule
          </a>
          .
        </p>
        <div className="mt-8">
          <Table caption="Metadata, capture window and CSE-CIC-IDS2018 schedule slot per pilot pcap" head={["Capture", "Window (UTC−4)", "CIC-IDS2018 slot", "What it holds"]} min="64rem">
            {CAPS.map((c) => {
              const d = capOf(c.id);
              return (
                <Row key={c.id} name={c.label}>
                  <td className={cn(TD, MONO, "text-muted")}>
                    {at(d.firstTs)} – {at(d.lastTs)}
                  </td>
                  <td className="px-4 py-3 text-[13.5px] text-muted">{c.slot}</td>
                  <td className={cn("min-w-[20rem] px-4 py-3 text-[13.5px] leading-snug", c.matches ? "text-muted" : "text-warn")}>{c.holds}</td>
                </Row>
              );
            })}
          </Table>
        </div>
        <ul className="mt-8 grid gap-4 md:grid-cols-2">
          {[
            "**Our rules followed the metadata.** They target nmap scans, Ares's C2 protocol and LOIC's TCP mode, none of which is in these captures, so a miss there says nothing about the rule.",
            "**The \"TCP flood\" is HOIC.** ET max's session stub counts " + int(hoicSessions) + " HTTP sessions, about " + tcpRate.toFixed(0) + " new sessions per second per attacker, below the 50 SYNs per second of Snort 1091051.",
            "**Label counts do not match the pcaps.** The two flood CSVs have no Type values, and the TCP-flood CSV covers fewer flows than the pcap holds; ET max's alerts outside any CSV flow window are " + pct(det(tcpFlood.name, "et2-max").offFlow / det(tcpFlood.name, "et2-max").alerts) + " of its TCP-flood alerts.",
            "**T1210 matches its label but holds one attack.** It is DVWA driven by Selenium, as stated, but only a password brute force (T1110.001 under an exploitation label), so the XSS, command-injection and traversal rules had nothing to match.",
          ].map((t) => (
            <li key={t} className="rounded-xl border border-line bg-panel p-6 text-[15px] leading-relaxed text-muted">
              <Rich text={t} />
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

function RuleIds({ ids }: { ids: string[] }) {
  if (!ids.length) return <span className="text-[13px] text-subtle">none</span>;
  return <span className={cn(MONO, "text-muted")}>{ids.join(", ")}</span>;
}

function Batch2() {
  const sur = fp2Of("suricata");
  const [s1, s2] = b2Sids("suricata");
  const fpRows: { name: string; f: { fpFlows: number; fpr: number; fpAlertsRaw: number; sids: number }; strong?: boolean; note?: string }[] = [
    ...B2_ENGINES.map((e) => ({ name: e.label + ", batch 2", f: fp2Of(e.key), strong: true })),
    ...OURS.map((r) => ({ name: r.label + ", pilot", f: fpOf(r.id) })),
    ...["et2-default", "et2-max", "et-suricata"].map((rs) => ({ name: LABEL[rs], f: fpOf(rs) })),
  ];
  return (
    <Section id="batch2" eyebrow="Batch 2" title={"Rules for " + B2.techniques + " more techniques and " + B2N + " captures the archive does not hold"} intro="The second batch takes every technique the paper's RS3 (Talos + ET Open default) misses or detects only partly, then spreads across tactics. The same three skills wrote the rules blind, from each capture's ATT&CK id and one-line metadata, and tested them on their own lab traffic.">
      <div role="note" className="mt-8 flex max-w-3xl gap-3 rounded-xl border border-warn/50 bg-warn/5 p-5">
        <CircleAlert className="mt-0.5 size-5 shrink-0 text-warn" aria-hidden />
        <p className="text-[15px] leading-relaxed text-ink/90">
          <strong className="font-semibold text-warn">Detection is not scored yet.</strong> None of the {B2N} batch-2 captures is among the {N} the archive publishes, so this section has no detection or recall figure. It shows which captures have a rule, next to the paper's cells, and the rules' false positives on the pilot's benign subset. The scorer is ready for the day the authors publish the captures.
        </p>
      </div>
      <dl className="mt-10 grid grid-cols-1 gap-px overflow-hidden rounded-xl border border-line bg-line sm:grid-cols-3">
        {B2_ENGINES.map((e) => (
          <div key={e.key} className="bg-ground p-5">
            <dt className="text-sm text-subtle">{e.label}</dt>
            <dd className="mt-2 font-display text-4xl font-bold tracking-[-0.04em] text-ink tabular-nums">{B2.counts[e.key].rules}</dd>
            <dd className="mt-1 text-sm leading-snug text-muted">
              alerting rules (helpers not counted); a rule for {B2.counts[e.key].captures} of {B2N} captures
            </dd>
          </div>
        ))}
      </dl>

      <h3 className="mt-16 font-display text-2xl font-semibold tracking-[-0.02em]">Which captures have a rule, next to the paper</h3>
      <p className="mt-3 max-w-3xl text-[15.5px] leading-relaxed text-muted">
        Paper cells as in Table 4: ● every pcap of the technique detected, ○ none, k/n partly. RS3 status: {rs3Count("miss")} captures are RS3 misses, {rs3Count("partial")} partial, {rs3Count("hit")} hits. The engine columns list the rules written for the capture, not detections.
      </p>
      <div className="mt-6">
        <Table caption="Batch-2 captures: tactic, the paper's Table 4 cells and the rules written per engine (rules written, not detections)" head={["Capture", "Tactic", "Paper RS3 status", ...RS.map((r) => "Paper " + r), "mmt-security rules", "Snort 3 rules", "Suricata 7 rules"]} min="96rem">
          {B2.captures.map((c) => (
            <tr key={c.name} className="transition-colors hover:bg-panel/60">
              <th scope="row" className="px-4 py-3 text-left font-normal">
                <span className="block whitespace-nowrap font-mono text-[13px] text-ink/90">{c.name}</span>
                <span className="mt-0.5 block min-w-[16rem] text-[12.5px] leading-snug text-subtle">{c.attack}</span>
              </th>
              <td className="whitespace-nowrap px-4 py-3 text-[13.5px] text-muted">{c.tactic}</td>
              <td className={cn(TD, "text-[13px]", c.rs3 === "miss" ? "text-warn" : c.rs3 === "partial" ? "text-muted" : "text-subtle")}>
                {RS3_LABEL[c.rs3]}
                {c.rs3 === "partial" ? " " + c.rs[2] : ""}
              </td>
              {c.rs.map((v, i) => (
                <td key={RS[i]} className={TD}>
                  <Paper v={v} />
                </td>
              ))}
              {B2_ENGINES.map((e) => (
                <td key={e.key} className="px-4 py-3 align-top">
                  <RuleIds ids={c.rules[e.key]} />
                </td>
              ))}
            </tr>
          ))}
          <Row name={"Captures with a rule, of " + B2N} strong>
            <td colSpan={8} className="px-4 py-3 text-[13px] text-subtle">
              Not a detection count.
            </td>
            {B2_ENGINES.map((e) => (
              <td key={e.key} className={cn(TD, MONO, "font-semibold text-ink")}>
                {B2.counts[e.key].captures}
              </td>
            ))}
          </Row>
        </Table>
      </div>
      <p className="mt-3 text-sm leading-relaxed text-subtle">
        <Rich text={"Batch-2 rules are not in the catalog until they are scored; the ids are in the [run folder](" + RUN2_URL + ") (`mmt-rules/`, `rules/`, `rules-suricata/`). T1070.005 (`net use /delete`) has no rule in any engine: on the wire it is an ordinary SMB2 share close. Why some captures have no rule in one engine is in [report.md section 2](" + blob2("report.md") + ")."} />
      </p>

      <h3 className="mt-16 font-display text-2xl font-semibold tracking-[-0.02em]">False positives on the same benign subset</h3>
      <p className="mt-3 max-w-3xl text-[15.5px] leading-relaxed text-muted">
        All batch-2 rules of an engine replayed together on the pilot's {fpOf("snort").pcaps} CSE-CIC-IDS2018 host captures ({int(B2.benignFlows)} flows, the same denominators as the pilot). Every alert counts as a false positive. FTTAR and GM need true positives, so they wait for the captures.
      </p>
      <div className="mt-6 max-w-4xl">
        <Table caption="False positives on the CSE-CIC-IDS2018 benign subset: batch-2 rules, pilot rules and ET Open" head={["Ruleset", "FP flows", "FPR (per flow)", "Raw alerts", "Distinct sids"]} min="40rem">
          {fpRows.map((r) => (
            <Row key={r.name} name={r.name} strong={r.strong}>
              <td className={cn(TD, MONO)}>{int(r.f.fpFlows)}</td>
              <td className={cn(TD, MONO, r.strong ? "text-ink" : "text-muted")}>{fpr(r.f.fpr)}</td>
              <td className={cn(TD, MONO, "text-muted")}>{int(r.f.fpAlertsRaw)}</td>
              <td className={cn(TD, MONO, "text-muted")}>{r.f.sids}</td>
            </Row>
          ))}
          {TABLE5.map((t) => (
            <Row key={t.id} name={<em>{t.label}</em>}>
              <td className={cn(TD, MONO, "italic text-subtle")}>{int(t.fpFlows)}</td>
              <td className={cn(TD, MONO, "italic text-subtle")}>{pct(t.fpr)}</td>
              <td className={cn(TD, MONO, "italic text-subtle")}>{int(t.fpAlertsRaw)}</td>
              <td className={cn(TD, MONO, "italic text-subtle")}>{t.sids}</td>
            </Row>
          ))}
        </Table>
      </div>
      <ul className="mt-8 max-w-4xl space-y-4">
        {[
          ...(Math.max(...B2.fp.map((f) => f.fpr)) < Math.min(fpOf("et2-default").fpr, fpOf("et-suricata").fpr)
            ? ["**Every batch-2 engine stays below ET Open on this subset.** The highest, Suricata 7 at " + fpr(sur.fpr) + ", compares with " + pct(fpOf("et2-default").fpr) + " for ET Open default and " + pct(fpOf("et-suricata").fpr) + " for ET Open on Suricata."]
            : []),
          "**Two MS17-010 rules make most of Suricata's.** " + s1.sid + " and " + s2.sid + " (" + s1.msg + "; " + s2.msg + ") account for " + int(b2Sum("suricata", 2)) + " of " + int(sur.fpFlows) + " FP flows, on inbound SMB probes from the Internet that the benign day contains.",
          "**Not the pilot's noise.** " +
            OURS.map((r) => r.label + " " + int(fp2Of(r.id).fpFlows) + " FP flows against the pilot's " + int(fpOf(r.id).fpFlows)).join("; ") +
            ". The pilot's Snort 3 false positives were one keep-alive rule, " + snortTop.sid + "; batch 2's come from flood, ICMP-exfiltration and SMB-exploit rules (per rule below).",
        ].map((c) => (
          <li key={c} className="flex gap-3 text-[15.5px] leading-relaxed text-muted">
            <CircleAlert className="mt-1 size-4 shrink-0 text-warn" aria-hidden />
            <span>
              <Rich text={c} />
            </span>
          </li>
        ))}
      </ul>
      <More title="Every batch-2 rule that raised a false positive">
        <Table caption="False-positive alerts and flows per batch-2 rule on the benign subset" head={["Engine", "Rule", "Message", "FP alerts", "FP flows", "Captures with alerts"]} min="60rem">
          {B2.fpSids.map((s) => (
            <Row key={s.ruleset + s.sid} name={ENGINE_LABEL[s.ruleset]}>
              <td className={cn(TD, MONO)}>{s.sid}</td>
              <td className="min-w-[22rem] px-4 py-3 text-[13px] leading-snug text-muted">{s.msg}</td>
              <td className={cn(TD, MONO, "text-muted")}>{int(s.fpAlerts)}</td>
              <td className={cn(TD, MONO, "text-muted")}>{int(s.fpFlows)}</td>
              <td className={cn(TD, MONO, "text-muted")}>
                {s.captures} of {fp2Of(s.ruleset).pcaps}
              </td>
            </Row>
          ))}
        </Table>
      </More>

      <h3 className="mt-16 font-display text-2xl font-semibold tracking-[-0.02em]">Crafted evidence replaced with real protocol traffic</h3>
      <p className="mt-3 max-w-3xl text-[15.5px] leading-relaxed text-muted">
        The writers were told not to build working offensive labs, so the Windows and Active Directory rules first rested on crafted traces. A Linux-only refresh replaced most of them with traffic from real open-source tools in cyberlab: a Samba AD domain controller driven by impacket, an impacket capture server, and cyberlab's LOIC reimplementation, with cyberlab's default benign set replayed against every rule.
      </p>
      <div className="mt-6 max-w-4xl">
        <Table caption="Real-protocol lab traces of the batch-2 refresh" head={["Lab", "Traces", "Traffic", "Techniques"]} min="36rem">
          {B2.refresh.labs.map((l) => (
            <Row key={l.lab} name={<span className="font-mono text-[13px]">{l.lab}</span>}>
              <td className={cn(TD, MONO, "text-muted")}>{l.traces}</td>
              <td className="whitespace-nowrap px-4 py-3 text-[13.5px] text-muted">{l.kind}</td>
              <td className={cn(TD, MONO, "text-muted")}>{l.techniques.length ? l.techniques.join(", ") : "benign only"}</td>
            </Row>
          ))}
        </Table>
      </div>
      <ul className="mt-8 grid max-w-5xl gap-4 md:grid-cols-2">
        {[
          "**Real attack traffic:** " + B2.refresh.results[0],
          "**Benign traffic:** " + B2.refresh.results[1],
          "**Revised on lab traffic only:** " + list(B2.refresh.revised.map((r) => ENGINE_LABEL[r.engine] + " " + r.id)) + "; helpers " + list(B2.refresh.removed.map((r) => ENGINE_LABEL[r.engine] + " " + r.id)) + " dropped. No dataset or benign-subset traffic was used.",
          "**Added:** " + B2.refresh.addedNote,
          "**Expected misses:** " + B2.refresh.expectedMisses.map((m) => m.replace(/[;.]$/, "")).join("; ") + ".",
          "**Still crafted-only:** " + B2.refresh.craftedOnly,
        ].map((t) => (
          <li key={t} className="rounded-xl border border-line bg-panel p-6 text-[15px] leading-relaxed text-muted">
            <Rich text={t} />
          </li>
        ))}
      </ul>
      <p className="mt-6 max-w-3xl text-sm leading-relaxed text-subtle">
        <Rich text={"[Batch-2 report](" + blob2("report.md") + "): selection, rules per capture, the cross-fire, false positives per rule and the refresh (section 4.1); [the re-evaluation diff](" + blob2("evidence/refresh-diff.md") + ") compares the runs before and after the revisions."} />
      </p>
    </Section>
  );
}

function Caveats() {
  return (
    <Section id="limits" eyebrow="Read the numbers with these" title="Limits">
      <ul className="mt-10 max-w-4xl space-y-4">
        {CAVEATS.map((c) => (
          <li key={c} className="flex gap-3 text-[15.5px] leading-relaxed text-muted">
            <CircleAlert className="mt-1 size-4 shrink-0 text-warn" aria-hidden />
            <span>
              <Rich text={c} />
            </span>
          </li>
        ))}
      </ul>
    </Section>
  );
}

function RuleLinks({ dir, files }: { dir: RuleDir; files: string[] }) {
  if (!files.length) return <span className="text-[13px] text-subtle">none</span>;
  return (
    <span className="flex flex-wrap gap-x-2 gap-y-1">
      {files.map((f) => (
        <a key={f} href={href(dir, f)} className={cn("font-mono text-[13px]", LINK)}>
          {f.split(".")[0]}
        </a>
      ))}
    </span>
  );
}

function Rules() {
  return (
    <section id="rules" className="scroll-mt-20 border-t border-line">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6 md:py-28">
        <p className="mb-3 text-sm font-medium text-signal">The rules</p>
        <h2 className="max-w-3xl font-display text-[clamp(1.9rem,4vw,2.9rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">
          {RULES_TOTAL} rules for {N} pcaps, three engines
        </h2>
        <p className="mt-5 max-w-2xl text-[17px] leading-relaxed text-muted">Each id opens the rule in the catalog, with how the attack works, the signal, its limits and the rule text. All rules of an engine were loaded together on every pcap.</p>
        <div className="mt-10">
          <Table caption="Rules written in the ATT&CK US26 pilot, per pcap and engine" head={["Capture", "mmt-security", "Snort 3", "Suricata 7"]} min="44rem">
            {CAPS.map((c) => (
              <Row key={c.id} name={c.label}>
                {OURS.slice()
                  .sort((a, b) => (a.key === "mmt" ? -1 : b.key === "mmt" ? 1 : 0))
                  .map((r) => (
                    <td key={r.id} className="px-4 py-3">
                      <RuleLinks dir={r.dir} files={ruleFiles(r.key, c.own[r.key])} />
                    </td>
                  ))}
              </Row>
            ))}
          </Table>
        </div>
      </div>
    </section>
  );
}

function Citation() {
  const cites = [
    "**Dataset:** J. Muñoz-Calle, R. Estepa Alonso, A. Estepa Alonso, J. E. Díaz-Verdejo, “MITRE ATT&CK Enterprise network attack PCAPNG dataset” (NetworkEnterprise-US26), Universidad de Sevilla, 2026, DOI [10.12795/11441/188391](" + DATA_DOI + "). Licensed [CC BY-NC-ND 4.0](" + LICENSE_URL + ").",
    "**Paper:** J. Muñoz-Calle, R. Estepa, A. Estepa, J. Díaz-Verdejo, [Detection capability and operational usability of network IDS Snort: A study based on MITRE ATT&CK framework](" + PAPER_URL + "), Computers & Security 172 (2027) 105189.",
    "**CSE-CIC-IDS2018:** I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization”, ICISSP 2018. [Dataset page](" + CIC_URL + ").",
  ];
  return (
    <Section id="citation" eyebrow="Sources and license" title="Citations" className="pt-0 md:pt-0">
      <ul className="mt-10 max-w-4xl space-y-4 text-[15.5px] leading-relaxed text-muted">
        {cites.map((c) => (
          <li key={c}>
            <Rich text={c} />
          </li>
        ))}
      </ul>
      <p className="mt-6 max-w-4xl text-sm leading-relaxed text-subtle">
        The dataset is used for research and is not redistributed: this page shows aggregate results only, and the run folder holds no pcap, flow CSV, per-flow table, address or alert sample from it. Download it from the{" "}
        <a href={DATA_URL} className={LINK}>
          University of Seville repository
        </a>
        .
      </p>
    </Section>
  );
}

function Reproduce() {
  return (
    <Section id="reproduce" eyebrow="Check it yourself" title="Every number above can be re-run from the run's files" className="pt-0 md:pt-0">
      <div className="mt-10 grid gap-8 lg:grid-cols-[1.2fr_1fr]">
        <CodeBlock code={REPRODUCE} title="reproduce" label="Reproduction commands" />
        <ul className="space-y-3 text-[15px] leading-relaxed text-muted">
          <li>
            <Rich text={"[Pilot report](" + blob("report.md") + "): the dataset gap, the fairness rule, every pilot table on this page, the post-hoc look at the pcaps and the limits."} />
          </li>
          <li>
            <Rich text={"[Pilot run folder](" + RUN_URL + "): the rules, each engine's generation notes, the lab traces, the harness and the scored CSVs the pilot sections are generated from."} />
          </li>
          <li>
            <Rich text={"[Batch-2 report](" + blob2("report.md") + ") and [run folder](" + RUN2_URL + "): the selection, the rules, the lab and real-protocol traces, and the false-positive CSVs the Batch 2 section is generated from."} />
          </li>
        </ul>
      </div>
      <div className="mt-14 flex flex-wrap gap-3">
        <Button asChild size="lg">
          <a href="docs.html#install">
            Get the six skills <ArrowRight />
          </a>
        </Button>
        <Button asChild size="lg" variant="outline">
          <a href="kitsune.html">The Kitsune case study</a>
        </Button>
      </div>
    </Section>
  );
}

export default function CaseStudyAttackUs26() {
  return (
    <Layout page="attack-us26">
      <Hero />
      <Gap />
      <Method />
      <Captures />
      <Results />
      <OwnRule />
      <Baseline />
      <FalsePositives />
      <Contents />
      <Batch2 />
      <Caveats />
      <Rules />
      <Citation />
      <Reproduce />
    </Layout>
  );
}
