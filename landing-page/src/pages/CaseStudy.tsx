import { ArrowRight, ArrowUpRight, CircleAlert, FileSearch, FlaskConical, GitCompareArrows, ListChecks, Microscope, PenLine, Repeat, Wrench } from "lucide-react";
import { Button } from "@/components/ui/button";
import { CaseStudyNav } from "@/components/CaseStudyNav";
import { CodeBlock } from "@/components/CodeBlock";
import { Layout, Section } from "@/components/Layout";
import { Rich } from "@/components/Rich";
import { EXAMPLES_URL, REPO_URL } from "@/lib/site";
import { cn } from "@/lib/utils";

// Every number on this page comes from examples/2026-11-19-tii-ssrc-23/report-full.md (the
// full-capture replay, which supersedes the 300k-packet slices of report.md) unless a comment
// names another source. The paper's figures are Table III of arXiv:2310.10661 (macro F1).

const RUN = "2026-11-19-tii-ssrc-23";
const RUN_URL = `${EXAMPLES_URL}/${RUN}`;
const blob = (f: string) => `${REPO_URL}/blob/main/examples/${RUN}/${f}`;
const PAPER_URL = "https://arxiv.org/abs/2310.10661";

// Catalog deep links use build-catalog.mjs's slug: the rule's path under examples/, extension
// dropped, every non-alphanumeric run turned into "-". check-dist.mjs fails the build when a
// catalog.html#<slug> link on any page has no rule behind it.
type RuleDir = "mmt-rules" | "rules" | "rules-suricata";
const href = (dir: RuleDir, file: string) => "catalog.html#" + `${RUN}-${dir}-${file}`.replace(/[^a-zA-Z0-9]+/g, "-").toLowerCase();

const RULES: { attack: string; category: string; mmt: string[]; sids: string[] }[] = [
  { attack: "TCP flag floods to port 0 (ACK, CWR, ECN, FIN, PSH, RST, URG)", category: "DoS", mmt: ["230.tcp_port0_flood"], sids: ["1000002.tcp_flag_flood_port0"] },
  { attack: "TCP SYN flood", category: "DoS", mmt: ["233.tcp_syn_flood"], sids: ["1000001.tcp_syn_flood"] },
  { attack: "UDP flood to port 0", category: "DoS", mmt: ["231.udp_port0_flood"], sids: ["1000003.udp_flood_port0"] },
  { attack: "ICMP echo flood", category: "DoS", mmt: ["232.icmp_echo_flood"], sids: ["1000004.icmp_echo_flood"] },
  { attack: "HTTP request flood", category: "DoS", mmt: ["234.http_request_flood"], sids: ["1000005.http_request_flood"] },
  { attack: "MAC flood (macof)", category: "DoS", mmt: ["246.macof_flood"], sids: ["1000006.macof_flood"] },
  { attack: "SSH password guessing", category: "Bruteforce", mmt: ["239.ssh_bruteforce"], sids: ["1000013.ssh_bruteforce"] },
  { attack: "FTP password guessing", category: "Bruteforce", mmt: ["240.ftp_bruteforce"], sids: ["1000014.ftp_bruteforce"] },
  { attack: "Telnet password guessing", category: "Bruteforce", mmt: ["241.telnet_bruteforce"], sids: ["1000015.telnet_bruteforce"] },
  { attack: "HTTP password guessing (phpMyAdmin)", category: "Bruteforce", mmt: ["242.http_bruteforce_phpmyadmin"], sids: ["1000016.http_bruteforce_phpmyadmin"] },
  { attack: "DNS query flood", category: "Bruteforce, Mirai", mmt: ["243.dns_query_flood"], sids: ["1000017.dns_query_flood"] },
  { attack: "TCP SYN port scan", category: "Info gathering", mmt: ["235.tcp_port_scan"], sids: ["1000007.tcp_syn_portscan"] },
  { attack: "TCP XMAS scan", category: "Info gathering", mmt: ["236.tcp_xmas_scan"], sids: ["1000008.tcp_xmas_scan"] },
  { attack: "TCP NULL scan", category: "Info gathering", mmt: ["237.tcp_null_scan"], sids: ["1000009.tcp_null_scan"] },
  { attack: "TCP FIN and Maimon scan", category: "Info gathering", mmt: ["238.tcp_fin_scan"], sids: ["1000010.tcp_fin_scan"] },
  { attack: "UDP port scan", category: "Info gathering", mmt: ["249.udp_port_scan"], sids: ["1000020.udp_portscan"] },
  { attack: "SCTP INIT scan", category: "Info gathering", mmt: ["247.sctp_init_scan"], sids: ["1000012.sctp_init_scan"] },
  { attack: "ICMP timestamp and address-mask host discovery", category: "Info gathering", mmt: ["248.icmp_discovery_scan"], sids: ["1000011.host_discovery_ping", "1000021.icmp_netmask_scan"] },
  { attack: "GRE flood (GREETH, GREIP)", category: "Mirai", mmt: ["244.gre_flood"], sids: ["1000018.gre_flood"] },
  { attack: "SYN flood with TCP window 0", category: "Mirai", mmt: ["245.mirai_syn_win0"], sids: ["1000019.mirai_syn_win0"] },
];

const STATS = [
  { v: "62", k: "rules", d: "20 mmt-security, 21 Snort 3 and 21 Suricata 7, one per attack mechanism" },
  { v: "43.6M", k: "packets replayed", d: "all 32 captures in full (26 GB), through each engine" },
  { v: "951 756", k: "labelled flows scored", d: "against the dataset's own CICFlowMeter labels" },
  { v: "0", k: "benign flows flagged", d: "by mmt-security and by Suricata, on six benign captures" },
];

const STEPS = [
  { icon: FileSearch, title: "Read the paper and the captures", text: "Four attack categories (DoS, Bruteforce, Information gathering, Mirai) split into 26 attack captures, plus 6 benign captures: audio, background, text, and video over HTTP, RTP and UDP." },
  { icon: PenLine, title: "Write one rule per mechanism, per engine", text: "20 mmt-security properties (ids 230–249) and 21 Snort 3 and 21 Suricata 7 rules (sids 1000001–1000021). All 42 Snort and Suricata rules pass the skills' lint; all 20 MMT rules compile with `-Werror`." },
  { icon: FlaskConical, title: "Replay everything in pinned engines", text: "32 captures × 3 engines = 96 replays, each exiting 0: Snort 3.7.3.0 and Suricata 7.0.17 in the skills' containers, mmt-security 1.2.20 on MMT-DPI 1.10.3. Snort and Suricata both analysed all 43 554 676 packets." },
  { icon: ListChecks, title: "Score against labels no engine produced", text: "Every alert is joined to the dataset's 8 656 767 labelled flows. An engine detects a flow when at least one of its alerts can be attributed to it; a benign flow that draws an alert counts as a false positive." },
  { icon: Repeat, title: "Check for overfitting", text: "The rules were designed on the first 300 000 packets of each capture. Six fresh slices (packets 300k–600k; 100k–250k for Telnet) that played no part in the design were replayed: all three engines still alerted on each of them." },
  { icon: Microscope, title: "Spot-check alerts in the packets", text: "A Snort XMAS-scan alert matches frames with TCP flags `0x29` (FIN+PSH+URG); MMT's port-0 flood alert matches SYNs to `tcp.dstport == 0`; Suricata's GRE alert matches 6 887 protocol-47 frames." },
  { icon: GitCompareArrows, title: "Compare with public rules", text: "38 ET Open rules and 6 Snort community rules for the same attacks, replayed over the same 32 captures and scored the same way." },
  { icon: Wrench, title: "Review what the deployment reported", text: "Deployed, two of these rules raised false alerts on workstations. `mmt-rule-review` reproduced both on lab and edited traces and fixed them, keeping every flood and scan alert: the [HTTP flood rule](" + EXAMPLES_URL + "/2026-11-25-review-rule309-http-flood-fp) and the [FIN/Maimon scan rule](" + EXAMPLES_URL + "/2026-11-25-review-rule313-fin-scan-fp). Both reviews are PARTIAL: no field capture reached the threshold, so the field effect is an estimate." },
];

const ENGINES = ["Snort 3", "Suricata 7", "mmt-security"] as const;
type Recall = { k: string; v: [number, number, number]; note?: string; total?: boolean };

// report-full.md `5, category table. DoS to 4 decimals: 0.9999 / 0.9999 / 1.0000.
const CATEGORY: Recall[] = [
  { k: "DoS, 12 subtypes", v: [1.0, 1.0, 1.0] },
  { k: "Bruteforce, 5 subtypes", v: [0.988, 0.877, 1.0] },
  { k: "Information gathering", v: [0.998, 0.422, 1.0], note: "Snort's 0.998 comes from its broad macof rule; without it Snort fires the same rules as Suricata." },
  { k: "Mirai, 8 subtypes", v: [0.986, 0.687, 0.916] },
  { k: "All attack flows", v: [0.998, 0.701, 0.997], total: true },
];

// report-full.md `5, per-capture table.
const PER_CAPTURE: Recall[] = [
  { k: "11 DoS floods: 8 TCP flag floods, UDP, ICMP, MAC", v: [1.0, 1.0, 1.0] },
  { k: "DoS HTTP flood", v: [1.0, 0.999, 1.0] },
  { k: "Bruteforce DNS", v: [0.997, 0.931, 1.0] },
  { k: "Bruteforce FTP", v: [0.998, 0.84, 1.0] },
  { k: "Bruteforce HTTP", v: [1.0, 1.0, 1.0] },
  { k: "Bruteforce SSH", v: [0.886, 0.65, 1.0] },
  { k: "Bruteforce Telnet", v: [1.0, 0.657, 1.0] },
  { k: "Information gathering", v: [0.998, 0.422, 1.0] },
  { k: "Mirai DDoS ACK", v: [0.873, 0, 0] },
  { k: "Mirai DDoS DNS", v: [1.0, 0.994, 1.0] },
  { k: "Mirai DDoS GREETH", v: [0.163, 0.082, 0.082] },
  { k: "Mirai DDoS GREIP", v: [0.145, 0.073, 0.073] },
  { k: "Mirai DDoS HTTP", v: [0.995, 0.601, 0.994] },
  { k: "Mirai DDoS SYN", v: [0.998, 0.2, 0.997] },
  { k: "Mirai DDoS UDP", v: [0.123, 0.025, 0] },
  { k: "Mirai scan and brute force", v: [0.975, 0.677, 0.967] },
];

// arXiv:2310.10661, Table III: best and lowest model per task, macro F1 on 75 per-flow features.
const PAPER = [
  { task: "Benign vs malicious", best: "XGBoost 98.79", worst: "SVM 57.87" },
  { task: "Traffic type (8 types: 4 benign, 4 attack)", best: "XGBoost 97.31", worst: "SVM 61.66" },
  { task: "Traffic subtype", best: "Extra Trees 93.36", worst: "MLP 78.41" },
];

// report.md `4: what the engines did that reading the rule would not reveal.
const FINDINGS = [
  "In Snort 3, the second argument of `flags` is a list of flags to ignore, not a mask. `flags:S,SA` matches the wrong set; SYN without ACK is `flags:S,FRPUCE`.",
  "Snort decapsulates GRE before rules run, so `ip_proto:47` and `alert gre` never fire: no Snort rule can see these GRE floods. Suricata (`ip_proto:47`) and MMT (`gre.proto`) both detect them.",
  "Snort has no IP total-length test, so macof's 20-byte IP packets can only be approximated with `dsize:0`, which also matches every empty TCP ACK. Suricata tests the IP header bytes exactly.",
  "Suricata 7.0.17 silently matched nothing with the mask forms of `flags`; the bare forms (`flags:S`, `flags:FPU`, `flags:0`) work.",
  "An mmt-security property needs at least two events; the compiler rejects single-event rules.",
  "A four-event MMT chain for “different destination ports” hung the engine on a 300k-packet flood, because pending instances grow quadratically. Rules 235 and 238 were redesigned as a one-shot context event plus a distinct-port counter, with bounded state.",
  "Thresholds had to follow the traffic: the brute-force captures ran about 6 connections per second from several sources, so `count 10, seconds 10` missed and `count 3, seconds 10` fired.",
];

// report-full.md `9.
const COMMUNITY = [
  "**Floods are missing from public rules.** 11 of the 12 DoS flood types (TCP flags, UDP, ICMP, HTTP, MAC) score 0 with ET Open and the Snort community rules. The exception is the SYN flood: ET DOS Tsunami SYN Flood fired 4 times on it, covering 0.14 of its flows when an alert is credited to its host pair.",
  "**Login guessing and scans are covered, and cleanly.** ET detects the Telnet, SSH and FTP brute force and the port scans with no benign false positives. Its NMAP scan rules ship disabled in ET Open and were enabled for the test.",
  "**Public Mirai rules look for command-and-control traffic and exploit payloads**, which these flood captures do not contain, so they score 0.",
  "**The Snort community corpus is Snort 2 syntax.** 7 of 13 candidate rules failed Snort 3 lint and were dropped; Snort's port-scan detection lives in a preprocessor, not in rules.",
];

const CAVEATS = [
  "**MMT's recall depends on how alerts are credited.** Its flood and scan rules raise one alert per time window, and the scorer credits that alert to every flow on the host pair. Counting only alerts that carry an exact destination port gives 0.008 instead of 0.997. Per-connection rules (brute force, Mirai scan) score the same either way.",
  "**Snort's recall leans on a loose rule.** The macof approximation (`dsize:0`) gives Snort its 0.998 on information gathering and its Mirai ACK and UDP credit, and it is the source of all 284 benign false-positive flows (325 503 alerts on the benign HTTP capture).",
  "**Several rules use artefacts of how the dataset was made:** hping3 aimed at port 0, Mirai's window-0 SYNs, macof's 20-byte IP packets. The same hping3 flood aimed at a real port would make the port-0 rules go dark.",
  "**Some attacks are missed.** Mirai DDoS ACK is about 0.4 packets per second of command-and-control-like Telnet over 11.7 hours, below any honest rate threshold. Mirai's UDP flood hits random high ports, and Snort and Suricata rules cannot count distinct ports. Recall on the GRE captures stays at 0.07–0.16, because most of their flows are plain Telnet and DNS that no rule claims.",
  "**Thresholds were tuned to this dataset** (3 to 100 events in 1 to 10 seconds). On another network the same values may raise false alerts or miss attacks.",
  "**The labels are noisy.** One host pair's non-TCP/UDP flow key carries about 30 different labels, and some 5-tuples reappear in other captures with the label they had there. These rows explain every DoS miss except Suricata's 39 real misses on the HTTP flood.",
  "**A rule can fire on the wrong attack.** The phpMyAdmin brute-force rule (242) raised 19 596 alerts on the HTTP flood capture. Recall is unaffected, but the alert names a different mechanism than the label.",
];

const REPRODUCE = [
  "# dataset: kaggle datasets download -d daniaherzalla/tii-ssrc-23 && unzip",
  "# rules:   examples/2026-11-19-tii-ssrc-23/{rules,rules-suricata,mmt-rules}",
  "snort.sh lint --rules rules/*.rules              # 21 rules",
  "suricata.sh lint --rules rules-suricata/*.rules  # 21 rules",
  "compile_rule <out>.so <rule>.xml                 # 20 rules, -Werror clean",
  "evidence-full/scripts/run_all.sh                 # 32 captures x 3 engines",
].join("\n");

const LINK = "text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal";
const fmt = (v: number) => (v === 1 ? "1.000" : v === 0 ? "0" : v.toFixed(3));

/** A recall value over a 2px line whose length is the value; the number carries the meaning. */
function Score({ v, strong }: { v: number; strong?: boolean }) {
  return (
    <div className="min-w-[4.5rem]">
      <span className={cn("font-mono text-[13px] tabular-nums", strong ? "font-semibold text-ink" : v < 0.5 ? "text-subtle" : "text-ink/90")}>{fmt(v)}</span>
      <div className="mt-1.5 h-0.5 w-full rounded-full bg-line" aria-hidden>
        <div className="h-0.5 rounded-full bg-signal/80" style={{ width: `${v > 0 ? Math.max(v * 100, 2) : 0}%` }} />
      </div>
    </div>
  );
}

function RecallTable({ caption, rows, firstCol }: { caption: string; rows: Recall[]; firstCol: string }) {
  return (
    <div className="overflow-x-auto rounded-xl border border-line">
      <table className="w-full min-w-[34rem] text-left text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead className="bg-panel text-subtle">
          <tr>
            <th scope="col" className="px-4 py-3 font-medium">{firstCol}</th>
            {ENGINES.map((e) => (
              <th key={e} scope="col" className="w-[19%] whitespace-nowrap px-4 py-3 font-medium">{e}</th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {rows.map((r) => (
            <tr key={r.k} className={cn("transition-colors hover:bg-panel/60", r.total && "bg-panel/40")}>
              <th scope="row" className={cn("px-4 py-3 align-top font-normal", r.total ? "font-medium text-ink" : "text-muted")}>
                {r.k}
                {r.note && <span className="mt-1 block text-xs leading-snug text-subtle">{r.note}</span>}
              </th>
              {r.v.map((v, j) => (
                <td key={ENGINES[j]} className="px-4 py-3 align-top">
                  <Score v={v} strong={r.total} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function RuleLinks({ dir, files }: { dir: RuleDir; files: string[] }) {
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

function Tiles({ items, mono }: { items: [string, string][]; mono?: boolean }) {
  return (
    <dl className="mt-3 grid grid-cols-3 gap-3">
      {items.map(([e, n]) => (
        <div key={e}>
          <dt className="text-xs text-subtle">{e}</dt>
          <dd className={cn("mt-1 font-semibold tabular-nums", mono ? "font-mono text-[15px] text-ink" : cn("font-display text-3xl font-bold tracking-[-0.03em]", n === "0" ? "text-ink" : "text-warn"))}>{n}</dd>
        </div>
      ))}
    </dl>
  );
}

function Hero() {
  return (
    <div className="relative">
      <div className="bg-grid pointer-events-none absolute inset-0 -top-16" aria-hidden />
      <div className="relative mx-auto max-w-6xl px-4 pb-16 pt-16 sm:px-6 md:pt-24">
        <div className="animate-rise mb-6">
          <CaseStudyNav current="tii-ssrc-23" />
        </div>
        <p className="animate-rise text-sm font-medium text-signal">Case study · TII-SSRC-23</p>
        <h1 className="animate-rise mt-3 max-w-4xl font-display text-[clamp(2.4rem,5.6vw,4.2rem)] font-bold leading-[1] tracking-[-0.04em] text-balance">
          62 rules for a published intrusion dataset, scored against its own labels
        </h1>
        <div className="animate-rise mt-6 max-w-2xl space-y-4 text-[17px] leading-relaxed text-muted text-pretty [animation-delay:120ms]">
          <p>
            TII-SSRC-23 is a public network-intrusion dataset whose{" "}
            <a href={PAPER_URL} className={LINK}>
              paper
            </a>{" "}
            (Herzalla, Lunardi and Andreoni Lopez, arXiv:2310.10661) benchmarks machine-learning detectors on it. This run used the three rule generators to write signatures for all four of its attack categories, in mmt-security, Snort 3 and Suricata 7, then replayed all of its captures through the three engines and checked each alert against the dataset's flow labels.
          </p>
          <p className="text-[15px]">
            Status <span className="rounded-[4px] border border-warn/50 px-1.5 py-0.5 font-mono text-[12px] text-warn">PARTIAL</span>: the traffic is a published dataset, not cyberlab captures, so by the repository's rule no rule from this run is COMPLETE.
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

function Method() {
  return (
    <Section id="method" eyebrow="What the run did" title="From a paper to scored rules in eight steps" intro="The workflow every skill follows (research, write, test, report), applied to a whole dataset at once and measured against labels that no engine produced.">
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

function Results() {
  return (
    <section id="results" className="scroll-mt-20 border-y border-line bg-panel/40">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6 md:py-28">
        <p className="mb-3 text-sm font-medium text-signal">Results</p>
        <h2 className="max-w-3xl font-display text-[clamp(1.9rem,4vw,2.9rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">
          Flow recall of 1.000 on DoS and brute force for mmt-security, with no benign flow flagged
        </h2>
        <p className="mt-5 max-w-2xl text-[17px] leading-relaxed text-muted text-pretty">
          Flow recall is the share of attack-labelled flows that drew at least one alert. Read it with the{" "}
          <a href="#caveats" className={LINK}>
            caveats
          </a>{" "}
          below: MMT's figure assumes an alert covers its host pair.
        </p>
        <div className="mt-10 grid gap-8 lg:grid-cols-[1.35fr_1fr]">
          <RecallTable caption="Flow recall by attack category, full captures" firstCol="Attack category" rows={CATEGORY} />
          <div className="flex flex-col gap-px overflow-hidden rounded-xl border border-line bg-line">
            <div className="bg-ground p-5">
              <p className="text-sm text-subtle">Benign flows flagged</p>
              <Tiles items={[["Snort 3", "284"], ["Suricata 7", "0"], ["mmt-security", "0"]]} />
              <p className="mt-3 text-sm leading-snug text-muted">All 284 come from one Snort rule, the macof approximation, firing on empty TCP ACKs in the benign HTTP capture.</p>
            </div>
            <div className="flex-1 bg-ground p-5">
              <p className="text-sm text-subtle">Alerts on the SYN flood capture (3.84M packets)</p>
              <Tiles mono items={[["Snort 3", "4 179 793"], ["Suricata 7", "3 586 016"], ["mmt-security", "1 080"]]} />
              <p className="mt-3 text-sm leading-snug text-muted">Snort and Suricata alert on every packet past the threshold. MMT raises one alert per rate window: it reports the incident, not the packets.</p>
            </div>
          </div>
        </div>
        <details className="group mt-8">
          <summary className="inline-flex cursor-pointer list-none items-center gap-2 text-[15px] font-medium text-ink hover:text-white [&::-webkit-details-marker]:hidden">
            <span className="text-signal transition-transform group-open:rotate-90" aria-hidden>
              ›
            </span>
            Recall for each of the 26 attack captures
          </summary>
          <div className="mt-5">
            <RecallTable caption="Flow recall per attack capture, full captures" firstCol="Capture" rows={PER_CAPTURE} />
            <p className="mt-3 text-sm leading-relaxed text-subtle">Snort's Mirai ACK and UDP recall is the macof approximation marking empty packets, not a signature for those floods.</p>
          </div>
        </details>
      </div>
    </section>
  );
}

function Paper() {
  return (
    <Section id="paper" eyebrow="Against the paper" title="Same flows, same labels, a different question" intro="The paper trains classifiers on 75 per-flow features and reports macro F1. The rules need no training and are scored by recall and by the benign flows they flag. The two are different metrics, so they sit side by side here rather than in a ranking.">
      <div className="mt-12 grid gap-8 lg:grid-cols-2">
        <div>
          <h3 className="font-display text-lg font-semibold">Paper baselines (macro F1, Table III)</h3>
          <div className="mt-4 overflow-x-auto rounded-xl border border-line">
            <table className="w-full min-w-[28rem] text-left text-sm">
              <caption className="sr-only">Machine-learning baselines from arXiv:2310.10661, Table III</caption>
              <thead className="bg-panel text-subtle">
                <tr>
                  <th scope="col" className="px-4 py-3 font-medium">Task</th>
                  <th scope="col" className="px-4 py-3 font-medium">Best</th>
                  <th scope="col" className="px-4 py-3 font-medium">Lowest</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {PAPER.map((p) => (
                  <tr key={p.task}>
                    <th scope="row" className="px-4 py-3 font-normal text-muted">{p.task}</th>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[13px] text-ink">{p.best}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[13px] text-muted">{p.worst}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-3 text-sm leading-relaxed text-subtle">F1 falls as the classes get finer: from 98.79 for attack or not to 93.36 for the subtype.</p>
        </div>
        <div>
          <h3 className="font-display text-lg font-semibold">This run's rules</h3>
          <ul className="mt-4 space-y-3 text-[15px] leading-relaxed text-muted">
            <li>
              <Rich text="Flow recall of **0.997** (mmt-security), **0.998** (Snort) and **0.701** (Suricata) over all attack flows, with 0, 284 and 0 benign flows flagged." />
            </li>
            <li>
              <Rich text="Each alert names the mechanism: a port-0 flood, a flag pattern, a scan fanning out over ports, a login rate. A classifier names a class." />
            </li>
            <li>
              <Rich text="Nothing to train or retrain. The cost moves to thresholds, which were set by hand for this traffic." />
            </li>
          </ul>
        </div>
      </div>
      <div className="mt-10 grid gap-px overflow-hidden rounded-xl border border-line bg-line md:grid-cols-2">
        <div className="bg-ground p-6">
          <p className="text-sm font-medium text-signal">Where the rules do better</p>
          <p className="mt-2 text-[15.5px] leading-relaxed text-ink/90">You can read why each alert fired, there is no training cost, and mmt-security and Suricata flagged no benign flow on the six benign captures (about 2.3 GB).</p>
        </div>
        <div className="bg-ground p-6">
          <p className="text-sm font-medium text-muted">Where machine learning does better</p>
          <p className="mt-2 text-[15.5px] leading-relaxed text-ink/90">Coverage is even. A classifier flags Mirai ACK, Mirai UDP and slow scans by statistical deviation where the rules stay silent, and it needs no protocol-by-protocol signature work.</p>
        </div>
      </div>
    </Section>
  );
}

function Community() {
  return (
    <Section id="public-rules" eyebrow="Against public rules" title="ET Open and the Snort community rules, on the same captures" intro="Before a rule ships, the generators look for an existing rule that already does the job. Here that check ran across the whole dataset." className="pt-0 md:pt-0">
      <ul className="mt-10 grid gap-4 md:grid-cols-2">
        {COMMUNITY.map((c) => (
          <li key={c} className="rounded-xl border border-line bg-panel p-6 text-[15px] leading-relaxed text-muted">
            <Rich text={c} />
          </li>
        ))}
      </ul>
    </Section>
  );
}

function Findings() {
  return (
    <section className="border-y border-line bg-panel/40">
      <div className="mx-auto grid max-w-6xl gap-10 px-4 py-20 sm:px-6 md:grid-cols-[0.8fr_1.2fr] md:py-24">
        <div>
          <p className="mb-3 text-sm font-medium text-signal">What testing caught</p>
          <h2 className="font-display text-[clamp(1.9rem,4vw,2.6rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">What replaying the rules caught</h2>
          <p className="mt-5 text-[16px] leading-relaxed text-muted">Most of these do not show when you read the rule: it lints and compiles clean, then fires on nothing, fires on the wrong packets or stalls the engine. Only running it on the captures exposed them.</p>
        </div>
        <ol className="flex flex-col divide-y divide-line border-l border-line">
          {FINDINGS.map((f) => (
            <li key={f} className="py-4 pl-6 text-[15px] leading-relaxed text-muted first:pt-0 last:pb-0">
              <Rich text={f} />
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}

function Caveats() {
  return (
    <Section id="caveats" eyebrow="Read the numbers with these" title="What the scores do not show">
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

function Rules() {
  return (
    <section id="rules" className="scroll-mt-20 border-t border-line">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6 md:py-28">
        <p className="mb-3 text-sm font-medium text-signal">The rules</p>
        <h2 className="max-w-3xl font-display text-[clamp(1.9rem,4vw,2.9rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">Twenty attack mechanisms, three engines</h2>
        <p className="mt-5 max-w-2xl text-[17px] leading-relaxed text-muted">Each id opens the rule in the catalog, with how the attack works, the signal the rule detects, its known limits and the rule text to download. The Snort and Suricata rules share sids.</p>
        <div className="mt-10 overflow-x-auto rounded-xl border border-line">
          <table className="w-full min-w-[44rem] text-left text-sm">
            <caption className="sr-only">Rules written in the TII-SSRC-23 run</caption>
            <thead className="bg-panel text-subtle">
              <tr>
                <th scope="col" className="px-4 py-3 font-medium">Attack</th>
                <th scope="col" className="px-4 py-3 font-medium">Paper category</th>
                <th scope="col" className="px-4 py-3 font-medium">mmt-security</th>
                <th scope="col" className="px-4 py-3 font-medium">Snort 3</th>
                <th scope="col" className="px-4 py-3 font-medium">Suricata 7</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {RULES.map((r) => (
                <tr key={r.attack} className="transition-colors hover:bg-panel/60">
                  <th scope="row" className="px-4 py-3 font-normal text-ink/90">{r.attack}</th>
                  <td className="px-4 py-3 text-muted">{r.category}</td>
                  <td className="px-4 py-3">
                    <RuleLinks dir="mmt-rules" files={r.mmt} />
                  </td>
                  <td className="px-4 py-3">
                    <RuleLinks dir="rules" files={r.sids} />
                  </td>
                  <td className="px-4 py-3">
                    <RuleLinks dir="rules-suricata" files={r.sids} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}

function Reproduce() {
  return (
    <Section id="reproduce" eyebrow="Check it yourself" title="Every number above is a file you can re-run" className="pt-0 md:pt-0">
      <div className="mt-10 grid gap-8 lg:grid-cols-[1.2fr_1fr]">
        <CodeBlock code={REPRODUCE} title="reproduce" label="Reproduction commands" />
        <ul className="space-y-3 text-[15px] leading-relaxed text-muted">
          <li>
            <Rich text={`[Full-capture report](${blob("report-full.md")}): the numbers on this page, the scoring method and the public-rule comparison.`} />
          </li>
          <li>
            <Rich text={`[First report](${blob("report.md")}): the slice run, the engine findings, the held-out replay and how each rule detects its attack.`} />
          </li>
          <li>
            <Rich text={`[Run folder](${RUN_URL}): rules for all three engines, the alert matrix, the flow scorer and per-capture alert samples. The captures are not copied there; download them from Kaggle.`} />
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
          <a href="catalog.html">Browse the rule catalog</a>
        </Button>
      </div>
    </Section>
  );
}

export default function CaseStudy() {
  return (
    <Layout page="tii-ssrc-23">
      <Hero />
      <Method />
      <Results />
      <Paper />
      <Community />
      <Findings />
      <Caveats />
      <Rules />
      <Reproduce />
    </Layout>
  );
}
