import type * as React from "react";
import { ArrowRight, ArrowUpRight, CircleAlert, FileSearch, FlaskConical, GitCompareArrows, ListChecks, PenLine, SearchCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { CaseStudyNav } from "@/components/CaseStudyNav";
import { CodeBlock } from "@/components/CodeBlock";
import { Layout, Section } from "@/components/Layout";
import { Rich } from "@/components/Rich";
import { EXAMPLES_URL, REPO_URL } from "@/lib/site";
import { cn } from "@/lib/utils";
import data from "@/generated/kitsune.json";

// Every number on this page comes from examples/2026-12-02-kitsune/report.md and its evidence/
// (scores.csv, detection.csv, attack_profile.tsv, posthoc.txt). The paper's figures are Fig. 9 of
// Mirsky et al., NDSS 2018, as read from the rendered figure (issue #89).

const RUN = "2026-12-02-kitsune";
const RUN_URL = `${EXAMPLES_URL}/${RUN}`;
const blob = (f: string) => `${REPO_URL}/blob/main/examples/${RUN}/${f}`;
const PAPER_URL = "https://ndss-symposium.org/wp-content/uploads/2018/02/ndss2018_03A-3_Mirsky_paper.pdf";
const DATA_URL = "https://archive.ics.uci.edu/dataset/516/kitsune+network+attack+dataset";

// Catalog deep links use build-catalog.mjs's slug (see CaseStudy.tsx).
type RuleDir = "mmt-rules" | "rules" | "rules-suricata";
const href = (dir: RuleDir, file: string) => "catalog.html#" + `${RUN}-${dir}-${file}`.replace(/[^a-zA-Z0-9]+/g, "-").toLowerCase();


const STEPS = [
  { icon: FileSearch, title: "Take the paper's nine attacks", text: "OS scan, fuzzing, video injection, ARP MitM, active wiretap, SSDP flood, SYN DoS, SSL renegotiation and Mirai, on an IP-camera network and an IoT Wi-Fi network. Packets are cut to 200 bytes and labelled one by one." },
  { icon: PenLine, title: "Write rules without looking at the data", text: "One agent per engine ran its generator skill from the attack table alone, tested on lab and crafted traffic, and was forbidden to open the captures. No rule changed after the first replay." },
  { icon: FlaskConical, title: "Replay every capture in full", text: "Snort 3.7.3.0 and Suricata 7.0.17 in the skills' containers, mmt-security 1.2.20 on MMT-DPI 1.10.3. Every replay exited 0; Snort and Suricata analysed every packet." },
  { icon: ListChecks, title: "Score per packet, as the paper does", text: "The paper's split: the first 1M packets train (Mirai: 52 minutes), the rest is scored. A rule set is one ROC point, so binary AUC = (TPR + 1 − FPR) / 2, the same formula that puts the paper's Suricata at 0.5." },
  { icon: GitCompareArrows, title: "Re-run public rules on the same packets", text: "Current ET Open, the Snort 3 community rules, Snort's `port_scan` and `arp_spoof` inspectors, Suricata's shipped event rules, and two community Suricata sets, scored the same way." },
  { icon: SearchCheck, title: "Look at what the labels mark", text: "After scoring, a look at the packets labelled malicious explains most misses: for four attacks they are not the packets a signature would see." },
];

// Attack order and display names; the paper's values are Fig. 9 of the paper (issue #89):
// Suricata+ET AUC and EER, Kitsune AUC with m = 10 and m = 1, batch GMM AUC.
const CAPS: { id: string; name: string; paperPackets: string; paper: [number, number, number, number, number] }[] = [
  { id: "os_scan", name: "OS Scan", paperPackets: "1 697 851", paper: [0.50001, 0.5, 0.94805, 0.94806, 0.94929] },
  { id: "ssdp_flood", name: "SSDP Flood", paperPackets: "4 077 266", paper: [0.50001, 0.50001, 0.99984, 0.99997, 0.99995] },
  { id: "video_injection", name: "Video Injection", paperPackets: "2 472 401", paper: [0.5006, 0.4997, 0.85378, 0.80458, 0.87324] },
  { id: "active_wiretap", name: "Active Wiretap", paperPackets: "4 554 925", paper: [0.5, 0.5, 0.88221, 0.90876, 0.87878] },
  { id: "mirai", name: "Mirai", paperPackets: "764 137", paper: [0.50046, 0.50023, 0.99919, 0.99857, 0.99928] },
  { id: "arp_mitm", name: "ARP MitM", paperPackets: "2 504 267", paper: [0.50001, 0.50001, 0.58423, 0.79499, 0.76709] },
  { id: "fuzzing", name: "Fuzzing", paperPackets: "2 244 139", paper: [0.5, 0.5, 0.99995, 0.99997, 0.99988] },
  { id: "syn_dos", name: "SYN DoS", paperPackets: "2 771 276", paper: [0.50003, 0.50002, 0.95024, 0.92289, 0.83353] },
  { id: "ssl_renegotiation", name: "SSL Renegotiation", paperPackets: "6 084 492", paper: [0.73159, 0.34539, 0.97353, 0.9392, 0.96509] },
];
// Snort and Suricata wrote no rule for these (ARP not matchable, RTP not comparable across packets, no wiretap signature).
const NO_RULE = new Set(["arp_mitm", "video_injection", "active_wiretap"]);
type Attribution = "pkt" | "strict" | "pair";
type Score = (typeof data.scores)[number];
const scoreOf = (rows: Score[], cap: string, rs: string, at: Attribution) => rows.find((s) => s.capture === cap && s.ruleset === rs && s.attribution === at);
const auc = (cap: string, rs: string, at: Attribution) => scoreOf(data.scores, cap, rs, at)?.auc ?? null;
// The Results heading compares, per attack, our best AUC as the Results table shows it (Snort and
// Suricata pkt, MMT strict and pair) with the paper's Suricata + ET AUC. Within ±0.05 counts as level.
const LEVEL = 0.05;
const ourBest = (id: string) =>
  Math.max(...[...(NO_RULE.has(id) ? [] : [auc(id, "snort", "pkt"), auc(id, "suricata", "pkt")]), auc(id, "mmt", "strict"), auc(id, "mmt", "pair")].map((v) => v ?? 0.5));
const VS_PAPER = CAPS.map((c) => ({ name: c.name, d: ourBest(c.id) - c.paper[0] }));
const ABOVE = VS_PAPER.filter((x) => x.d > LEVEL).map((x) => x.name);
const BELOW = VS_PAPER.filter((x) => x.d < -LEVEL).map((x) => x.name);
const LEVEL_N = VS_PAPER.length - ABOVE.length - BELOW.length;
const NUM = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"];
const count = (n: number) => `${NUM[n] ?? n} attack${n === 1 ? "" : "s"}`;
const HEADLINE = [
  ABOVE.length ? `Above the paper's Suricata on ${count(ABOVE.length)}` : "",
  LEVEL_N ? `level with it on ${count(LEVEL_N)}` : "",
  BELOW.length ? `below it on ${BELOW.join(" and ")}` : "",
]
  .filter(Boolean)
  .join(", ")
  .replace(/^l/, "L");
const det = (cap: string, rs: string) => data.detection.find((d) => d.capture === cap && d.ruleset === rs);

const OURS_SETS = [
  { id: "snort", label: "Snort 3" },
  { id: "suricata", label: "Suricata 7" },
  { id: "mmt", label: "mmt-security" },
  { id: "et-suricata", label: "ET Open re-run" },
];
const PUBLIC_SETS = [
  { id: "et-suricata", label: "ET Open (53 116)" },
  { id: "comm-snort", label: "Snort 3 community (4 041)" },
  { id: "snort-inspectors", label: "Snort port_scan + arp_spoof" },
  { id: "suricata-events", label: "Suricata shipped events (369)" },
  { id: "hunting-suricata", label: "TGI hunting (256)" },
  { id: "pt-suricata", label: "PT AttackDetection (186)" },
];
const TOTAL_PACKETS = data.captures.reduce((n, c) => n + c.packets, 0);
const IDS_BENIGN_FP = data.scores.filter((s) => (s.ruleset === "snort" || s.ruleset === "suricata") && s.attribution === "pkt").reduce((n, s) => n + s.fp, 0);
const cap = (id: string) => data.captures.find((c) => c.name === id)!;
const int = (n: number) => n.toLocaleString("en-US").replace(/,/g, " ");

const STATS = [
  { v: "30", k: "rules", d: "10 mmt-security, 11 Snort 3 and 9 Suricata 7, written blind from the attack descriptions" },
  { v: `${(TOTAL_PACKETS / 1e6).toFixed(1)}M`, k: "packets replayed", d: "all 9 captures in full, through every engine and ruleset" },
  { v: "6", k: "public rulesets", d: "ET Open (53 116 rules), Snort 3 community, Snort's scan and ARP inspectors, and three more" },
  { v: String(IDS_BENIGN_FP), k: "benign packets flagged", d: "by our Snort and Suricata rules, on every capture" },
];


const LABELS = [
  "**SYN DoS:** the execute part holds **25 SYNs** to the camera. The 7 038 attack labels mark ACK and PSH packets of one HTTPS session, so no SYN-flood rule, ours or ET's, can fire.",
  "**Fuzzing:** the fuzzer sends **UDP to port 51002, mostly IP fragments**, not the HTTP CGI requests the attack was described as. Most labels mark the camera's relayed video stream.",
  "**ARP MitM:** **no ARP packet is labelled malicious.** The labels mark the relayed camera traffic, so even a perfect ARP-poisoning alert scores a packet TPR of 0.",
  "**Mirai:** **86 %** of the attack labels are ARP broadcasts from one infected device. The Telnet scan and brute force, which the rules target, are a small slice.",
  "**Truncation is not the cause.** Snort and Suricata do not decode a frame cut at 200 bytes, and 56–98 % of the surveillance frames are cut, but a replay on length-repaired copies changed almost nothing: the frames the rules look for were short to begin with.",
];

const CAVEATS = [
  "**Attribution decides MMT's numbers.** MMT reports incidents, not packets. *Strict* credits an alert to its whole flow, *pair* to its host pair within ±60 s. Snort and Suricata are scored on the exact packet that alerted.",
  "**Snort's OS Scan score comes from generic rules.** The SYN-flood and port-scan rules raised 65 000 alerts each on nmap's port sweep; the three nmap OS-probe rules fired once each.",
  "**One MMT rule is loose.** Rule 256 (RTP continuity) fires 1 006 times on a benign UDP stream in the SSL Renegotiation capture, which pushes that row below 0.5, and its Active Wiretap pair score (0.704) is overlap with the relayed RTP, not wiretap detection.",
  "**The paper's ET ruleset (2017-11-14, 13 465 rules) was not found** in any archive; current ET Open was replayed with `HOME_NET` set to RFC 1918 and `EXTERNAL_NET=any`, because the whole testbed is private addresses.",
  "**Every rule is PARTIAL.** Only MMT 254, 260 and 261 were proven on real tool traffic (cyberlab); the rest on crafted traces. Two captures are also smaller than the paper's Table III (Active Wiretap, SSL Renegotiation).",
];

const RULES: { attack: string; mmt: string[]; snort: string[]; suricata: string[] }[] = [
  { attack: "OS Scan", mmt: ["254.nmap_os_scan"], snort: ["1000001.os_scan_nmap_t3_probe", "1000011.os_scan_nmap_ecn_probe", "1000012.os_scan_nmap_ie_probe", "1000016.os_scan_syn_portscan"], suricata: ["1000001.nmap_os_probe_t3", "1000021.nmap_os_probe_ecn"] },
  { attack: "Fuzzing", mmt: ["255.http_cgi_fuzzing"], snort: ["1000002.fuzzing_sfuzz_http_request"], suricata: ["1000002.sfuzz_http_fuzzing"] },
  { attack: "Video Injection", mmt: ["256.rtp_video_injection"], snort: [], suricata: [] },
  { attack: "ARP MitM", mmt: ["257.arp_mitm_poisoning"], snort: [], suricata: [] },
  { attack: "Active Wiretap", mmt: [], snort: [], suricata: [] },
  { attack: "SSDP Flood", mmt: ["259.ssdp_flood"], snort: ["1000006.ssdp_flood_unicast_msearch"], suricata: ["1000006.ssdp_msearch_flood"] },
  { attack: "SYN DoS", mmt: ["260.hping3_syn_dos"], snort: ["1000007.syn_dos_hping3"], suricata: ["1000007.hping3_syn_flood_web"] },
  { attack: "SSL Renegotiation", mmt: ["261.tls_renegotiation"], snort: ["1000008.ssl_renegotiation_encrypted_ccs"], suricata: ["1000008.tls_renegotiation_flood"] },
  { attack: "Mirai", mmt: ["262.mirai_telnet_bruteforce", "263.mirai_telnet_scan", "264.mirai_telnet_payload"], snort: ["1000009.mirai_telnet_bruteforce_failures", "1000010.mirai_telnet_scan", "1000015.mirai_busybox_token"], suricata: ["1000009.mirai_telnet_bruteforce", "1000010.mirai_scan_seq_eq_dst"] },
];

const REPRODUCE = [
  "# report.md section 7, verbatim. <repo> is your clone of this repository.",
  "# on lg-montimage; paths are defaults in evidence/scripts/env.sh (override via env)",
  "mkdir -p ~/datasets/kitsune && cd ~/datasets/kitsune",
  "wget -c https://archive.ics.uci.edu/static/public/516/kitsune+network+attack+dataset.zip -O kitsune.zip",
  "H=<repo>/examples/2026-12-02-kitsune/evidence/scripts",
  "bash $H/prep.sh                       # extract pcaps + labels, captures.tsv (split)",
  "chmod 644 ~/datasets/kitsune/extracted/*/*   # the zip stores 0700 files; the engine containers must read them",
  "for n in $(awk 'NR>1{print $1}' ~/experiments/kitsune/captures.tsv); do",
  "  bash $H/pkt_table.sh \"$n\" \"$(awk -F'\\t' -v n=$n '$1==n{print $2}' ~/experiments/kitsune/captures.tsv)\"; done",
  "# ET Open: rules.emergingthreats.net/open/suricata-7.0.17/emerging.rules.tar.gz -> ~/experiments/kitsune/et/",
  "#   tar xzf ...; cat rules/*.rules | grep '^alert' > enabled.rules",
  "bash $H/build_mmt.sh                  # compile mmt-rules/*.xml into the MMT run dir",
  "PAR=3 bash $H/run_all.sh              # snort suricata mmt et-suricata, full captures",
  "bash $H/score_all.sh                  # scores.csv, detection.csv",
  "bash $H/repair.sh && CAPS=~/experiments/kitsune/captures-repaired.tsv OUT_SUFFIX=-repaired \\",
  "  bash $H/run_all.sh snort suricata et-suricata && bash $H/score_all.sh --out out-repaired --rulesets snort,suricata,et-suricata",
  "python3 $H/profile.py > attack_profile.tsv   # post-hoc only",
  "# public rulesets (§4.5): download into ~/experiments/kitsune/public/ as in evidence/public/README.md, then",
  "PAR=3 bash $H/run_all.sh comm-snort snort-inspectors suricata-events hunting-suricata pt-suricata && bash $H/score_all.sh",
  "bash $H/posthoc.sh > posthoc.txt              # post-hoc only; also writes cut_frames.tsv",
].join("\n");

const LINK = "text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal";

/** One binary AUC: 0.5 is chance, so only values clearly above it are emphasised. */
function Auc({ v, paper }: { v: number | null; paper?: boolean }) {
  if (v === null) return <span className="text-[13px] text-subtle">no rule</span>;
  const good = v >= 0.8;
  return (
    <span className={cn("font-mono text-[13px] tabular-nums", good ? (paper ? "text-ink" : "font-semibold text-signal") : v < 0.5 ? "text-warn" : "text-muted")}>
      {paper ? String(v) : v.toFixed(3)}
    </span>
  );
}

function Hero() {
  return (
    <div className="relative">
      <div className="bg-grid pointer-events-none absolute inset-0 -top-16" aria-hidden />
      <div className="relative mx-auto max-w-6xl px-4 pb-16 pt-16 sm:px-6 md:pt-24">
        <div className="animate-rise mb-6">
          <CaseStudyNav current="kitsune" />
        </div>
        <p className="animate-rise text-sm font-medium text-signal">Case study · Kitsune (NDSS 2018)</p>
        <h1 className="animate-rise mt-3 max-w-4xl font-display text-[clamp(2.4rem,5.6vw,4.2rem)] font-bold leading-[1] tracking-[-0.04em] text-balance">
          Blind rules against a paper's signature baseline, scored packet by packet
        </h1>
        <div className="animate-rise mt-6 max-w-2xl space-y-4 text-[17px] leading-relaxed text-muted text-pretty [animation-delay:120ms]">
          <p>
            The Kitsune dataset comes with a{" "}
            <a href={PAPER_URL} className={LINK}>
              paper
            </a>{" "}
            (Mirsky, Doitshman, Elovici and Shabtai, NDSS 2018) in which Suricata with 13 465 Emerging Threats rules detected almost nothing: an AUC of 0.5 on eight of nine attacks. This run wrote rules for the same nine attacks in mmt-security, Snort 3 and Suricata 7, without looking at the captures, and scored them the same way.
          </p>
          <p className="text-[15px]">
            Status <span className="rounded-[4px] border border-warn/50 px-1.5 py-0.5 font-mono text-[12px] text-warn">PARTIAL</span>: most rules were tested on crafted traces, and for four attacks the labels mark packets no signature can see.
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
    <Section id="method" eyebrow="What the run did" title="Six steps from the attack list to a packet-level score" intro="The fairness rule came first: no rule may be tuned on the captures it is scored on.">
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

const TH = "whitespace-nowrap px-4 py-3 font-medium";
const TD = "whitespace-nowrap px-4 py-3";

function Table({ caption, head, children, min = "52rem" }: { caption: string; head: React.ReactNode[]; children: React.ReactNode; min?: string }) {
  return (
    <div tabIndex={0} role="region" aria-label={caption} className="overflow-x-auto rounded-xl border border-line focus-visible:outline-offset-[-2px]">
      <table className="w-full text-left text-sm" style={{ minWidth: min }}>
        <caption className="sr-only">{caption}</caption>
        <thead className="bg-panel text-subtle">
          <tr>
            {head.map((h, i) => (
              <th key={i} scope="col" className={TH}>{h}</th>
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
        <span className="text-signal transition-transform group-open:rotate-90" aria-hidden>›</span>
        {title}
      </summary>
      <div className="mt-5">{children}</div>
    </details>
  );
}

const Row = ({ name, children }: { name: string; children: React.ReactNode }) => (
  <tr className="transition-colors hover:bg-panel/60">
    <th scope="row" className="whitespace-nowrap px-4 py-3 font-normal text-ink/90">{name}</th>
    {children}
  </tr>
);

function Dataset() {
  return (
    <Section id="dataset" eyebrow="The dataset" title="Nine captures, labelled packet by packet" intro="UCI repository id 516 (DOI 10.24432/C5D90Q, CC BY 4.0). Every capture starts benign; the attacker joins later. Scoring covers only the execute part, after the paper's training split, and no capture has an attack packet before its split.">
      <div className="mt-10">
        <Table caption="Kitsune captures, labels and split" head={["Capture", "Packets", "Paper Table III", "Attack packets", "First attack packet", "Scored from packet", "Frames cut to 200 B (first 300k)"]}>
          {CAPS.map((c) => {
            const d = cap(c.id);
            return (
              <Row key={c.id} name={c.name}>
                <td className={cn(TD, "font-mono text-[13px] tabular-nums")}>{int(d.packets)}</td>
                <td className={cn(TD, "font-mono text-[13px] tabular-nums", int(d.packets) !== c.paperPackets && "text-warn")}>{c.paperPackets}</td>
                <td className={cn(TD, "font-mono text-[13px] tabular-nums")}>{int(d.attack)}</td>
                <td className={cn(TD, "font-mono text-[13px] tabular-nums")}>{int(d.firstAttack)}</td>
                <td className={cn(TD, "font-mono text-[13px] tabular-nums")}>
                  {int(d.split)} <span className="text-subtle">({d.splitRule === "time-52.0min" ? "52 min" : "1M"})</span>
                </td>
                <td className={cn(TD, "font-mono text-[13px] tabular-nums")}>{d.cut ? `${Math.round((100 * d.cut.cut) / d.cut.sample)} %` : "n/a"}</td>
              </Row>
            );
          })}
        </Table>
      </div>
      <p className="mt-3 text-sm leading-relaxed text-subtle">Two published captures are smaller than the paper says (orange). Mirai is split at 52 minutes because it has fewer than 1M packets.</p>
    </Section>
  );
}

function Results() {
  return (
    <section id="results" className="scroll-mt-20 border-y border-line bg-panel/40">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6 md:py-28">
        <p className="mb-3 text-sm font-medium text-signal">Results</p>
        <h2 className="max-w-3xl font-display text-[clamp(1.9rem,4vw,2.9rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">
          {HEADLINE}
        </h2>
        <p className="mt-5 max-w-2xl text-[17px] leading-relaxed text-muted text-pretty">
          Binary AUC on the scored part of each capture; 0.5 is chance. Snort, Suricata and ET are scored on the exact packet each alert fired on (<em>pkt</em>); MMT, which reports incidents, under two attributions: <em>strict</em> credits an alert to its whole flow, <em>pair</em> to its host pair within ±60 s. Read it with the{" "}
          <a href="#labels" className={LINK}>label findings</a> and the <a href="#caveats" className={LINK}>caveats</a>.
        </p>
        <div className="mt-10">
          <Table caption="Binary AUC per attack for our rules, the ET Open re-run and the paper's baselines" head={["Attack", "Snort 3", "Suricata 7", "MMT, strict", "MMT, pair", "ET Open re-run", "Paper: Suricata + ET (AUC / EER)", "Paper: Kitsune m=10 / m=1", "Paper: GMM"]} min="60rem">
            {CAPS.map((c) => (
              <Row key={c.id} name={c.name}>
                <td className={TD}><Auc v={NO_RULE.has(c.id) ? null : auc(c.id, "snort", "pkt")} /></td>
                <td className={TD}><Auc v={NO_RULE.has(c.id) ? null : auc(c.id, "suricata", "pkt")} /></td>
                <td className={TD}><Auc v={auc(c.id, "mmt", "strict")} /></td>
                <td className={TD}><Auc v={auc(c.id, "mmt", "pair")} /></td>
                <td className={TD}><Auc v={auc(c.id, "et-suricata", "pkt")} /></td>
                <td className={TD}><Auc v={c.paper[0]} paper /> <span className="text-subtle">/</span> <span className="font-mono text-[13px] text-muted">{c.paper[1]}</span></td>
                <td className={TD}><Auc v={c.paper[2]} paper /> <span className="text-subtle">/</span> <Auc v={c.paper[3]} paper /></td>
                <td className={TD}><Auc v={c.paper[4]} paper /></td>
              </Row>
            ))}
          </Table>
        </div>
        <p className="mt-3 text-sm leading-relaxed text-subtle">"No rule": the engine's rules cannot match ARP or compare RTP across packets, or the attack (a transparent bridge) leaves no signature. The paper's detectors produce a score and are swept over thresholds; a rule set is one ROC point, so its AUC is (TPR + 1 − FPR) / 2. The heading compares our best cell per attack with the paper's Suricata + ET AUC (within ±{LEVEL} counts as level): above on {ABOVE.join(", ")}{BELOW.length ? `; below on ${BELOW.join(", ")}` : ""}. Active Wiretap is above only through MMT's loose rule 256 under pair attribution (see the caveats).</p>
        <div className="mt-10 grid gap-px overflow-hidden rounded-xl border border-line bg-line md:grid-cols-3">
          {[
            ["SSDP Flood", "1.000 for Snort and Suricata", `Snort alerted on all but ${int(scoreOf(data.scores, "ssdp_flood", "snort", "pkt")!.fn)} of the ${int(cap("ssdp_flood").attack)} attack packets, Suricata on all but ${int(scoreOf(data.scores, "ssdp_flood", "suricata", "pkt")!.fn)}, with no benign packet flagged. The paper's Suricata scored 0.50001; Kitsune 0.99984.`],
            ["OS Scan", "0.999 for Snort", `Snort's SYN-flood and port-scan rules caught nmap's port sweep (${int(scoreOf(data.scores, "os_scan", "snort", "pkt")!.tp)} of ${int(cap("os_scan").attack)} attack packets, ${scoreOf(data.scores, "os_scan", "snort", "pkt")!.fp} benign). Suricata, with no port-scan rule, did not.`],
            ["Video Injection", "0.862 for MMT", "Rule 256 tracks RTP sequence and SSRC breaks across packets, which Snort and Suricata rules cannot express. Kitsune scored 0.854."],
          ].map(([k, v, d]) => (
            <div key={k} className="bg-ground p-5">
              <p className="text-sm text-subtle">{k}</p>
              <p className="mt-1.5 font-display text-xl font-semibold text-ink">{v}</p>
              <p className="mt-2 text-sm leading-snug text-muted">{d}</p>
            </div>
          ))}
        </div>
        {(["pkt", "strict", "pair"] as Attribution[]).map((at) => (
          <More key={at} title={`Every count under ${at} attribution: TPR / FPR / AUC`}>
            <Table caption={`TPR, FPR and binary AUC under ${at} attribution`} head={["Attack", ...OURS_SETS.filter((r) => at !== "pkt" || r.id !== "mmt").map((r) => r.label)]}>
              {CAPS.map((c) => (
                <Row key={c.id} name={c.name}>
                  {OURS_SETS.filter((r) => at !== "pkt" || r.id !== "mmt").map((r) => {
                    const s = scoreOf(data.scores, c.id, r.id, at);
                    return (
                      <td key={r.id} className={cn(TD, "font-mono text-[13px] tabular-nums text-muted")}>
                        {s ? (
                          <>
                            {s.tpr.toFixed(3)} / {s.fpr.toFixed(4)} / <Auc v={s.auc} />
                            <span className="mt-1 block text-[12px] text-subtle">
                              TP {int(s.tp)} · FN {int(s.fn)} · FP {int(s.fp)} · TN {int(s.tn)}
                            </span>
                          </>
                        ) : (
                          "n/a"
                        )}
                      </td>
                    );
                  })}
                </Row>
              ))}
            </Table>
            <p className="mt-3 text-sm text-subtle">Each cell gives TPR / FPR / AUC, with its TP / FN / FP / TN packet counts below. {at === "pkt" ? "MMT has no pkt attribution: it reports incidents without a packet number." : at === "strict" ? "Strict is not time-bounded and is bidirectional, so victim replies (labelled benign) count as false positives." : "Pair credits every packet between the two hosts within ±60 s of an alert."}</p>
          </More>
        ))}
      </div>
    </section>
  );
}

function Detection() {
  return (
    <Section id="detection" eyebrow="Per attack" title="Did anything fire once the attack started?" intro="Per capture: whether an alert fired after the first attack packet in the scored part, how long after it, and how many alerts the scored part drew. Detecting the attack is not the same as scoring well per packet: see the label findings.">
      <div className="mt-10">
        <Table caption="Per-attack detection, time to first alert and alert counts" head={["Attack", ...OURS_SETS.map((r) => r.label)]}>
          {CAPS.map((c) => (
            <Row key={c.id} name={c.name}>
              {OURS_SETS.map((r) => {
                const d = det(c.id, r.id);
                return (
                  <td key={r.id} className={cn(TD, "text-[13px]")}>
                    {d?.detected ? (
                      <span className="text-ink">
                        yes, <span className="font-mono tabular-nums">{d.ttfa?.toFixed(1)} s</span> <span className="text-subtle">· {int(d.exec ?? 0)} alerts</span>
                      </span>
                    ) : (
                      <span className="text-subtle">no</span>
                    )}
                  </td>
                );
              })}
            </Row>
          ))}
        </Table>
      </div>
    </Section>
  );
}

function Benign() {
  return (
    <Section id="benign" eyebrow="False positives" title="Alerts on benign traffic" intro="Alerts raised before each capture's first attack packet, and inside the training part (both entirely benign), plus the packet-level false-positive rate on the scored part." className="pt-0 md:pt-0">
      <div className="mt-10">
        <Table caption="Benign-traffic alerts per engine" head={["Capture", ...OURS_SETS.map((r) => r.label)]}>
          {CAPS.map((c) => (
            <Row key={c.id} name={c.name}>
              {OURS_SETS.map((r) => {
                const d = det(c.id, r.id);
                const pk = scoreOf(data.scores, c.id, r.id, "pkt");
                const bad = (d?.beforeAttack ?? 0) > 0;
                return (
                  <td key={r.id} className={cn(TD, "font-mono text-[13px] tabular-nums", bad ? "text-warn" : "text-muted")}>
                    {int(d?.beforeAttack ?? 0)} / {int(d?.train ?? 0)}
                    {pk && <span className="text-subtle"> · FPR {pk.fpr.toFixed(4)}</span>}
                  </td>
                );
              })}
            </Row>
          ))}
        </Table>
      </div>
      <p className="mt-3 text-sm leading-relaxed text-subtle">Cells read: alerts before the first attack packet / alerts in the training part · pkt FPR on the scored part. MMT's benign alerts come from rule 256 (RTP continuity) on a benign UDP stream and rule 257 (ARP) on Mirai.</p>
    </Section>
  );
}

function Truncation() {
  const sets = [
    { id: "snort", label: "Snort 3" },
    { id: "suricata", label: "Suricata 7" },
    { id: "et-suricata", label: "ET Open" },
  ];
  const alertsOf = (rows: typeof data.detection, cap: string, rs: string) => rows.find((d) => d.capture === cap && d.ruleset === rs)?.alerts ?? 0;
  const repairedDet = data.scoresRepaired;
  return (
    <section id="truncation" className="scroll-mt-20 border-y border-line bg-panel/40">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6 md:py-24">
        <p className="mb-3 text-sm font-medium text-signal">Secondary run</p>
        <h2 className="max-w-3xl font-display text-[clamp(1.9rem,4vw,2.6rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">Truncation is not why the rules missed</h2>
        <p className="mt-5 max-w-3xl text-[16px] leading-relaxed text-muted">
          Snort and Suricata do not decode a frame cut at 200 bytes past IP. The same rulesets were replayed on copies made with <code className="font-mono text-[14px]">tcprewrite --fixlen=trunc</code>, which shrinks each IP length field to the captured bytes and adds none. Packet AUC, original → repaired:
        </p>
        <div className="mt-8">
          <Table caption="Packet AUC on the original and the length-repaired captures" head={["Attack", ...sets.map((s) => s.label)]} min="40rem">
            {CAPS.map((c) => (
              <Row key={c.id} name={c.name}>
                {sets.map((s) => {
                  const a = scoreOf(data.scores, c.id, s.id, "pkt")?.auc ?? null;
                  const b = scoreOf(repairedDet, c.id, s.id, "pkt")?.auc ?? null;
                  return (
                    <td key={s.id} className={cn(TD, "font-mono text-[13px] tabular-nums text-muted")}>
                      <Auc v={a} /> → <Auc v={b} />
                    </td>
                  );
                })}
              </Row>
            ))}
          </Table>
        </div>
        <p className="mt-3 text-sm leading-relaxed text-subtle">
          Alerts, original → repaired: Snort on OS Scan {int(alertsOf(data.detection, "os_scan", "snort"))} → {int(alertsOf(data.detectionRepaired, "os_scan", "snort"))}; Suricata on SSL Renegotiation {int(alertsOf(data.detection, "ssl_renegotiation", "suricata"))} → {int(alertsOf(data.detectionRepaired, "ssl_renegotiation", "suricata"))}; every other cell unchanged. The frames the rules look for (SYNs, M-SEARCH requests, request lines) were short to begin with.
        </p>
      </div>
    </section>
  );
}

function Public() {
  return (
    <Section id="public-rules" eyebrow="Against public rules" title="Six public rulesets on the same packets" intro="Each cell is packet AUC / pair AUC. The one attack a public signature covers well, SSDP Flood, is the one our rules cover too; nothing public catches OS Scan at packet level or any of the other seven attacks.">
      <div className="mt-10">
        <Table caption="Packet and pair AUC of public rulesets per attack" head={["Attack", ...PUBLIC_SETS.map((s) => s.label)]} min="60rem">
          {CAPS.map((c) => (
            <Row key={c.id} name={c.name}>
              {PUBLIC_SETS.map((s) => (
                <td key={s.id} className={TD}>
                  <Auc v={auc(c.id, s.id, "pkt")} /> <span className="text-subtle">/</span> <Auc v={auc(c.id, s.id, "pair")} />
                </td>
              ))}
            </Row>
          ))}
        </Table>
      </div>
      <More title="Alerts per public ruleset: whole capture / before the first attack packet">
        <Table caption="Public ruleset alert counts" head={["Capture", ...PUBLIC_SETS.map((s) => s.label)]} min="60rem">
          {CAPS.map((c) => (
            <Row key={c.id} name={c.name}>
              {PUBLIC_SETS.map((s) => {
                const d = det(c.id, s.id);
                return (
                  <td key={s.id} className={cn(TD, "font-mono text-[13px] tabular-nums", (d?.beforeAttack ?? 0) > 0 ? "text-warn" : "text-muted")}>
                    {int(d?.alerts ?? 0)} / {int(d?.beforeAttack ?? 0)}
                  </td>
                );
              })}
            </Row>
          ))}
        </Table>
      </More>
      <ul className="mt-8 grid gap-4 md:grid-cols-2">
        {[
          "**Snort 3 community** catches the SSDP Flood exactly (sid 45157, *SSDP M-SEARCH ssdp-all potential amplified DDoS*). Its other hits are ICMP and SNMP informational rules that fire on benign traffic as well.",
          "**ET Open** raised 8 alerts in all: database-port scan rules on OS Scan and *ET DOS Possible SSDP Amplification Scan* on SSDP Flood. One alert per window scores 0.5 per packet and 0.95–0.99 per host pair.",
          "**Snort's `port_scan` and `arp_spoof` inspectors** report incidents; per host pair `port_scan` reaches 0.775 on OS Scan, but both alert throughout the benign traffic.",
          "**Suricata's shipped event rules** fire *IPv4 truncated packet* on every frame cut at 200 bytes: noise, not detection. The TGI hunting and Positive Technologies rules raised no alert at all.",
        ].map((c) => (
          <li key={c} className="rounded-xl border border-line bg-panel p-6 text-[15px] leading-relaxed text-muted">
            <Rich text={c} />
          </li>
        ))}
      </ul>
    </Section>
  );
}

function Fired() {
  const sets = [...OURS_SETS.filter((s) => s.id !== "et-suricata"), ...PUBLIC_SETS];
  return (
    <Section id="fired" eyebrow="Raw alert counts" title="Which rules fired, per capture" intro="Rule id (or sid; gid:sid for Snort's built-in inspectors) and alerts over the whole capture. Snort and Suricata count packets; MMT counts incidents." className="pt-0 md:pt-0">
      <More title="Show the alert counts for every ruleset and capture">
        <Table caption="Alerts per rule, per ruleset and capture" head={["Capture", ...sets.map((s) => s.label)]} min="80rem">
          {CAPS.map((c) => (
            <Row key={c.id} name={c.name}>
              {sets.map((s) => {
                const f = (data.fired as Record<string, Record<string, { id: string; n: number }[]>>)[s.id]?.[c.id] ?? [];
                const top = [...f].sort((a, b) => b.n - a.n);
                return (
                  <td key={s.id} className="px-4 py-3 align-top font-mono text-[12px] leading-relaxed text-muted">
                    {top.length ? top.slice(0, 6).map((x) => <div key={x.id}>{x.id} ×{int(x.n)}</div>) : <span className="text-subtle">none</span>}
                    {top.length > 6 && <div className="text-subtle">+{top.length - 6} more</div>}
                  </td>
                );
              })}
            </Row>
          ))}
        </Table>
      </More>
    </Section>
  );
}

function Labels() {
  return (
    <section id="labels" className="scroll-mt-20 border-y border-line bg-panel/40">
      <div className="mx-auto grid max-w-6xl gap-10 px-4 py-20 sm:px-6 md:grid-cols-[0.8fr_1.2fr] md:py-24">
        <div>
          <p className="mb-3 text-sm font-medium text-signal">Why the misses</p>
          <h2 className="font-display text-[clamp(1.9rem,4vw,2.6rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">What the labels mark</h2>
          <p className="mt-5 text-[16px] leading-relaxed text-muted">A post-hoc look at the packets labelled malicious, run after the scores were final; no rule changed afterwards. It is also why the paper's Suricata sits at 0.5.</p>
        </div>
        <ol className="flex flex-col divide-y divide-line border-l border-line">
          {LABELS.map((f) => (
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
        <h2 className="max-w-3xl font-display text-[clamp(1.9rem,4vw,2.9rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">Nine attacks, three engines</h2>
        <p className="mt-5 max-w-2xl text-[17px] leading-relaxed text-muted">Each id opens the rule in the catalog, with how the attack works, the signal, its limits and the rule text.</p>
        <div tabIndex={0} role="region" aria-label="Rules written in the Kitsune run" className="mt-10 overflow-x-auto rounded-xl border border-line focus-visible:outline-offset-[-2px]">
          <table className="w-full min-w-[44rem] text-left text-sm">
            <caption className="sr-only">Rules written in the Kitsune run</caption>
            <thead className="bg-panel text-subtle">
              <tr>
                <th scope="col" className="px-4 py-3 font-medium">Attack</th>
                <th scope="col" className="px-4 py-3 font-medium">mmt-security</th>
                <th scope="col" className="px-4 py-3 font-medium">Snort 3</th>
                <th scope="col" className="px-4 py-3 font-medium">Suricata 7</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {RULES.map((r) => (
                <tr key={r.attack} className="transition-colors hover:bg-panel/60">
                  <th scope="row" className="px-4 py-3 font-normal text-ink/90">{r.attack}</th>
                  <td className="px-4 py-3"><RuleLinks dir="mmt-rules" files={r.mmt} /></td>
                  <td className="px-4 py-3"><RuleLinks dir="rules" files={r.snort} /></td>
                  <td className="px-4 py-3"><RuleLinks dir="rules-suricata" files={r.suricata} /></td>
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
    <Section id="reproduce" eyebrow="Check it yourself" title="Every number above can be re-run from the run's files" className="pt-0 md:pt-0">
      <div className="mt-10 grid gap-8 lg:grid-cols-[1.2fr_1fr]">
        <CodeBlock code={REPRODUCE} title="reproduce" label="Reproduction commands" />
        <ul className="space-y-3 text-[15px] leading-relaxed text-muted">
          <li>
            <Rich text={`[Report](${blob("report.md")}): the setup, the split, the fairness rule, every table on this page and the limits.`} />
          </li>
          <li>
            <Rich text={`[Run folder](${RUN_URL}): the rules, each engine's generation notes, the lab traces, the harness and the scored CSVs. The captures are not copied there; download them from the [UCI repository](${DATA_URL}).`} />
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
          <a href="tii-ssrc-23.html">The TII-SSRC-23 case study</a>
        </Button>
      </div>
    </Section>
  );
}

export default function CaseStudyKitsune() {
  return (
    <Layout page="kitsune">
      <Hero />
      <Method />
      <Dataset />
      <Results />
      <Detection />
      <Benign />
      <Truncation />
      <Public />
      <Fired />
      <Labels />
      <Caveats />
      <Rules />
      <Reproduce />
    </Layout>
  );
}
