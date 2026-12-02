import { ArrowRight, ArrowUpRight, CircleAlert, FileSearch, FlaskConical, GitCompareArrows, ListChecks, PenLine, SearchCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { CaseStudyNav } from "@/components/CaseStudyNav";
import { CodeBlock } from "@/components/CodeBlock";
import { Layout, Section } from "@/components/Layout";
import { Rich } from "@/components/Rich";
import { EXAMPLES_URL, REPO_URL } from "@/lib/site";
import { cn } from "@/lib/utils";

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

const STATS = [
  { v: "30", k: "rules", d: "10 mmt-security, 11 Snort 3 and 9 Suricata 7, written blind from the attack descriptions" },
  { v: "21.0M", k: "packets replayed", d: "all 9 captures in full, through every engine and ruleset" },
  { v: "6", k: "public rulesets", d: "ET Open (53 116 rules), Snort 3 community, Snort's scan and ARP inspectors, and three more" },
  { v: "0", k: "benign packets flagged", d: "by our Snort and Suricata rules, on every capture" },
];

const STEPS = [
  { icon: FileSearch, title: "Take the paper's nine attacks", text: "OS scan, fuzzing, video injection, ARP MitM, active wiretap, SSDP flood, SYN DoS, SSL renegotiation and Mirai, on an IP-camera network and an IoT Wi-Fi network. Packets are cut to 200 bytes and labelled one by one." },
  { icon: PenLine, title: "Write rules without looking at the data", text: "One agent per engine ran its generator skill from the attack table alone, tested on lab and crafted traffic, and was forbidden to open the captures. No rule changed after the first replay." },
  { icon: FlaskConical, title: "Replay every capture in full", text: "Snort 3.7.3.0 and Suricata 7.0.17 in the skills' containers, mmt-security 1.2.20 on MMT-DPI 1.10.3. Every replay exited 0; Snort and Suricata analysed every packet." },
  { icon: ListChecks, title: "Score per packet, as the paper does", text: "The paper's split: the first 1M packets train (Mirai: 52 minutes), the rest is scored. A rule set is one ROC point, so binary AUC = (TPR + 1 − FPR) / 2, the same formula that puts the paper's Suricata at 0.5." },
  { icon: GitCompareArrows, title: "Re-run public rules on the same packets", text: "Current ET Open, the Snort 3 community rules, Snort's `port_scan` and `arp_spoof` inspectors, Suricata's shipped event rules, and two community Suricata sets, scored the same way." },
  { icon: SearchCheck, title: "Look at what the labels mark", text: "After scoring, a look at the packets labelled malicious explains most misses: for four attacks they are not the packets a signature would see." },
];

type Row = { k: string; snort: number | null; suricata: number | null; mmtS: number; mmtP: number; et: number; pS: number; pK: number };
// report.md §4.1 (scores.csv): Snort, Suricata and ET at packet level; MMT strict and pair.
const OURS: Row[] = [{"k":"ARP MitM","snort":null,"suricata":null,"mmtS":0.499,"mmtP":0.499,"et":0.5,"pS":0.50001,"pK":0.58423},{"k":"Fuzzing","snort":0.5,"suricata":0.5,"mmtS":0.5,"mmtP":0.5,"et":0.5,"pS":0.5,"pK":0.99995},{"k":"Mirai","snort":0.506,"suricata":0.506,"mmtS":0.514,"mmtP":0.519,"et":0.5,"pS":0.50046,"pK":0.99919},{"k":"OS Scan","snort":0.999,"suricata":0.5,"mmtS":0.947,"mmtP":0.5,"et":0.5,"pS":0.50001,"pK":0.94805},{"k":"SSDP Flood","snort":1,"suricata":1,"mmtS":0.5,"mmtP":0.5,"et":0.5,"pS":0.50001,"pK":0.99984},{"k":"SSL Renegotiation","snort":0.5,"suricata":0.5,"mmtS":0.382,"mmtP":0.371,"et":0.5,"pS":0.73159,"pK":0.97353},{"k":"SYN DoS","snort":0.5,"suricata":0.5,"mmtS":0.5,"mmtP":0.5,"et":0.5,"pS":0.50003,"pK":0.95024},{"k":"Video Injection","snort":null,"suricata":null,"mmtS":0.862,"mmtP":0.816,"et":0.5,"pS":0.5006,"pK":0.85378},{"k":"Active Wiretap","snort":null,"suricata":null,"mmtS":0.523,"mmtP":0.704,"et":0.5,"pS":0.5,"pK":0.88221}];

const PUBLIC_SETS = ["ET Open (53 116)", "Snort 3 community (4 041)", "Snort port_scan + arp_spoof", "Suricata shipped events (369)", "TGI hunting (256)", "PT AttackDetection (186)"];
// report.md §4.5 and §4.1 (scores.csv): [pkt AUC, pair AUC] per ruleset.
const PUBLIC: { k: string; v: [number, number][] }[] = [{"k":"ARP MitM","v":[[0.5,0.5],[0.5,0.616],[0.5,0.565],[0.599,0.502],[0.5,0.5],[0.5,0.5]]},{"k":"Fuzzing","v":[[0.5,0.5],[0.5,0.5],[0.5,0.726],[0.554,0.501],[0.5,0.5],[0.5,0.5]]},{"k":"Mirai","v":[[0.5,0.5],[0.4,0.382],[0.492,0.305],[0.498,0.498],[0.5,0.5],[0.5,0.5]]},{"k":"OS Scan","v":[[0.5,0.947],[0.5,0.947],[0.5,0.775],[0.14,0.052],[0.5,0.5],[0.5,0.5]]},{"k":"SSDP Flood","v":[[0.5,0.995],[1,0.931],[0.5,0.852],[0.207,0.5],[0.5,0.5],[0.5,0.5]]},{"k":"SSL Renegotiation","v":[[0.5,0.5],[0.5,0.5],[0.5,0.245],[0.713,0.496],[0.5,0.5],[0.5,0.5]]},{"k":"SYN DoS","v":[[0.5,0.5],[0.5,0.5],[0.5,0.355],[0.574,0.378],[0.5,0.5],[0.5,0.5]]},{"k":"Video Injection","v":[[0.5,0.5],[0.5,0.75],[0.5,0.358],[0.501,0.501],[0.5,0.5],[0.5,0.5]]},{"k":"Active Wiretap","v":[[0.5,0.5],[0.5,0.473],[0.5,0.534],[0.598,0.501],[0.5,0.5],[0.5,0.5]]}];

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
  "# dataset: UCI id 516 (DOI 10.24432/C5D90Q), kitsune+network+attack+dataset.zip",
  "H=examples/2026-12-02-kitsune/evidence/scripts",
  "bash $H/prep.sh && bash $H/build_mmt.sh     # captures.tsv (split), MMT rules",
  "PAR=3 bash $H/run_all.sh                    # snort suricata mmt et-suricata",
  "PAR=3 bash $H/run_all.sh comm-snort snort-inspectors suricata-events hunting-suricata pt-suricata",
  "bash $H/score_all.sh                        # scores.csv, detection.csv",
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

function Results() {
  const th = "whitespace-nowrap px-4 py-3 font-medium";
  return (
    <section id="results" className="scroll-mt-20 border-y border-line bg-panel/40">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6 md:py-28">
        <p className="mb-3 text-sm font-medium text-signal">Results</p>
        <h2 className="max-w-3xl font-display text-[clamp(1.9rem,4vw,2.9rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">
          Above the paper's Suricata on three attacks, level with it on the rest
        </h2>
        <p className="mt-5 max-w-2xl text-[17px] leading-relaxed text-muted text-pretty">
          Binary AUC on the scored part of each capture; 0.5 is chance. Snort and Suricata are scored on the exact packet each alert fired on; MMT, which reports incidents, under two attributions. Read it with the{" "}
          <a href="#labels" className={LINK}>
            label findings
          </a>{" "}
          and the{" "}
          <a href="#caveats" className={LINK}>
            caveats
          </a>
          .
        </p>
        <div className="mt-10 overflow-x-auto rounded-xl border border-line">
          <table className="w-full min-w-[52rem] text-left text-sm">
            <caption className="sr-only">Binary AUC per attack for our rules, the ET Open re-run and the paper's baselines</caption>
            <thead className="bg-panel text-subtle">
              <tr>
                <th scope="col" className={th}>Attack</th>
                <th scope="col" className={th}>Snort 3</th>
                <th scope="col" className={th}>Suricata 7</th>
                <th scope="col" className={th}>MMT, strict</th>
                <th scope="col" className={th}>MMT, pair</th>
                <th scope="col" className={cn(th, "border-l border-line")}>ET Open re-run</th>
                <th scope="col" className={th}>Paper: Suricata + ET</th>
                <th scope="col" className={th}>Paper: Kitsune</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {OURS.map((r) => (
                <tr key={r.k} className="transition-colors hover:bg-panel/60">
                  <th scope="row" className="px-4 py-3 font-normal text-ink/90">{r.k}</th>
                  <td className="px-4 py-3"><Auc v={r.snort} /></td>
                  <td className="px-4 py-3"><Auc v={r.suricata} /></td>
                  <td className="px-4 py-3"><Auc v={r.mmtS} /></td>
                  <td className="px-4 py-3"><Auc v={r.mmtP} /></td>
                  <td className="border-l border-line px-4 py-3"><Auc v={r.et} /></td>
                  <td className="px-4 py-3"><Auc v={r.pS} paper /></td>
                  <td className="px-4 py-3"><Auc v={r.pK} paper /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="mt-3 text-sm leading-relaxed text-subtle">"No rule": the engine's rules cannot match ARP or compare RTP across packets, or the attack (a transparent bridge) leaves no signature. Kitsune is the paper's autoencoder (m = 10), trained on the same first 1M packets.</p>
        <div className="mt-10 grid gap-px overflow-hidden rounded-xl border border-line bg-line md:grid-cols-3">
          {[
            ["SSDP Flood", "1.000 for Snort and Suricata", "Every one of the 1.44M unicast SSDP packets alerted, with no benign packet flagged. The paper's Suricata scored 0.50001; Kitsune 0.99984."],
            ["OS Scan", "0.999 for Snort", "Snort's SYN-flood and port-scan rules caught nmap's port sweep (65 518 packets, none benign). Suricata, with no port-scan rule, did not."],
            ["Video Injection", "0.862 for MMT", "Rule 256 tracks RTP sequence and SSRC breaks across packets, which Snort and Suricata rules cannot express. Kitsune scored 0.854."],
          ].map(([k, v, d]) => (
            <div key={k} className="bg-ground p-5">
              <p className="text-sm text-subtle">{k}</p>
              <p className="mt-1.5 font-display text-xl font-semibold text-ink">{v}</p>
              <p className="mt-2 text-sm leading-snug text-muted">{d}</p>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

function Public() {
  const th = "whitespace-nowrap px-3 py-3 font-medium";
  return (
    <Section id="public-rules" eyebrow="Against public rules" title="Six public rulesets on the same packets" intro="Each cell is packet AUC / pair AUC. The one attack a public signature covers well, SSDP Flood, is the one our rules cover too; nothing public catches OS Scan at packet level or any of the other seven attacks.">
      <div className="mt-10 overflow-x-auto rounded-xl border border-line">
        <table className="w-full min-w-[56rem] text-left text-sm">
          <caption className="sr-only">Packet and pair AUC of public rulesets per attack</caption>
          <thead className="bg-panel text-subtle">
            <tr>
              <th scope="col" className={th}>Attack</th>
              {PUBLIC_SETS.map((s) => (
                <th key={s} scope="col" className={th}>{s}</th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {PUBLIC.map((r) => (
              <tr key={r.k} className="transition-colors hover:bg-panel/60">
                <th scope="row" className="px-3 py-3 font-normal text-ink/90">{r.k}</th>
                {r.v.map(([p, q], j) => (
                  <td key={PUBLIC_SETS[j]} className="whitespace-nowrap px-3 py-3">
                    <Auc v={p} /> <span className="text-subtle">/</span> <Auc v={q} />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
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
        <div className="mt-10 overflow-x-auto rounded-xl border border-line">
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
    <Section id="reproduce" eyebrow="Check it yourself" title="Every number above is a file you can re-run" className="pt-0 md:pt-0">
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
      <Results />
      <Public />
      <Labels />
      <Caveats />
      <Rules />
      <Reproduce />
    </Layout>
  );
}
