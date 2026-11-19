import { ArrowRight, ArrowUpRight, Boxes, FileCheck2, FlaskConical, GitCompareArrows, GitPullRequest, MessageSquareText, Plus, Radar, ShieldAlert, Terminal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Layout, Section } from "@/components/Layout";
import { Gap, Rich } from "@/components/Rich";
import { tree } from "@/lib/site";

const EVIDENCE_PATH = "examples/2026-11-18-snort-to-mmt-httpbrowser-ua/evidence.txt";

// Verbatim lines from the evidence file; the terminal only colours the PASS/RESULT tokens.
const EVIDENCE = [
  "PASS mmt-attack    attack.pcap: 4 alert(s) for rule 230 (need >= 4)",
  "PASS snort-attack attack.pcap: 4 alert(s) for sid 1:42886 (need >= 4)",
  "PASS equiv     attack: mmt 4 / snort 4 alerts; benign: mmt 0 / snort 0",
  "RESULT PASS",
];

const SCENARIOS = [
  "The mixed boolean `a == 2 || b == 18 && c > 0` compiles silently into wrong C, and `compile_rule` exits 0 even when gcc fails.",
  "mmt-security's rule 77 for Log4Shell raises 0 alerts on the canonical `${jndi:ldap://…}` request.",
  "On a real nginx HTTP/2 Rapid Reset capture, tshark counts 100 RST_STREAM frames and MMT-DPI v1.10.1 reports 0, because its http2 dissector reads only the first frame per TCP segment.",
];

const CONSEQUENCES = [
  "Crafted pcaps compress timing. vsftpd waits about 1 s per failed login, so a brute-force window that passes on a crafted trace can miss the real server.",
  "A hand conversion from Snort or Suricata to mmt-security can drop a `nocase` or widen a header-field match to the whole payload, and no engine compares the two rules' alerts.",
  "A one-frame-per-segment test pcap hides a dissector gap that a real capture exposes, so the rule passes review and misses the attack.",
];

const FEATURES = [
  { icon: FileCheck2, text: "Every rule ships with its evidence: alert counts on the attack and benign traces, the sha256 of each pcap, and a RESULT line you can re-run." },
  { icon: FlaskConical, text: "Test traffic comes from cyberlab, an isolated Docker lab that runs the attack against a real server, such as ProFTPD, and records each capture with its provenance." },
  { icon: GitCompareArrows, text: "The converters replay the original rule in Suricata 7.0.17 or Snort 3.7.3.0 and the converted rule in mmt-security on the same traces. They pass only when both engines alert on the attack and both stay silent on the benign trace." },
  { icon: Radar, text: "When MMT-DPI cannot see a field the rule needs, mmt-rule-generator writes a request for the MMT-DPI maintainers instead of a rule that can never fire." },
  { icon: Boxes, text: "Snort and Suricata run in pinned Docker containers with no network, no capabilities and a read-only filesystem; MMT runs in its own Linux container, never on the host." },
];

const SKILLS = [
  { name: "mmt-rule-generator", version: "1.6.0", what: "Attack description, CVE or ATT&CK id → mmt-security XML rule" },
  { name: "snort-rule-generator", version: "1.0.0", what: "Attack description, CVE or ATT&CK id → Snort 3 rule" },
  { name: "suricata-rule-generator", version: "1.0.0", what: "Attack description, CVE or ATT&CK id → Suricata 7 rule" },
  { name: "suricata-to-mmt-rule", version: "1.0.0", what: "Suricata rule → mmt-security XML rule" },
  { name: "snort-to-mmt-rule", version: "1.0.0", what: "Snort 3 (or Snort 2) rule → mmt-security XML rule" },
];

const STEPS = [
  { icon: Terminal, text: "Install the skills with `npx skills` or `asm`, plus cyberlab for lab traffic." },
  { icon: MessageSquareText, text: "Start your agent in the target repo and type `/mmt-rule-generator CVE-2021-44228`, or paste a Snort or Suricata rule into a converter." },
  { icon: FlaskConical, text: "The skill researches the attack, checks the engine can see the fields, writes the rule and replays it on attack and benign traces." },
  { icon: GitPullRequest, text: "It registers the rule in the repo's test suite and writes a report. It opens a PR only when you said `PR: yes`." },
];

const FAQ = [
  { q: "Which agents can run the skills?", a: "Any agent that `npx skills` or `asm` installs into. The commands in the install guide target Claude Code; the mmt-rule-generator evals ran on a Pi agent." },
  { q: "Do I need Docker?", a: "Yes. MMT, Snort and Suricata run only inside Linux containers that the skills build and pin." },
  { q: "Where does the test traffic come from?", a: "From the cyberlab skill, which captures attack and benign traces in an isolated Docker lab. mmt-rule-generator can also use pcaps from the repo or public sources; without cyberlab it falls back to a crafted pcap labelled synthetic. The Snort and Suricata generators stop at PARTIAL instead of faking traffic." },
  { q: "What if the engine cannot see the field the rule needs?", a: "mmt-rule-generator writes a feature request for the MMT-DPI maintainers. The Snort and Suricata generators report a GAP, for example when the payload is inside TLS, instead of a rule that cannot fire." },
  { q: "Will it push code or open issues on its own?", a: "No. PR and issue actions need `PR: yes` or `Issue: yes` from you. That gate was added after a test run filed a real GitHub issue in unattended mode." },
  { q: "What has not been verified yet?", a: "The Snort and Suricata generators and both converters have self-tests and one end-to-end rule each, but their eval prompts have had no with-skill or baseline runs. mmt-rule-generator has no baseline runs either, and the real PR path (push and `gh pr create`) is untested." },
  { q: "How is it licensed?", a: "Apache-2.0. Third-party rules in the examples keep their own licence: Emerging Threats Open (BSD) and the Snort 3 Community Ruleset (GPL v2)." },
];

function EvidenceTerminal() {
  return (
    <figure className="signal-edge overflow-hidden rounded-xl border border-line bg-panel shadow-[0_30px_80px_-40px_rgb(0_255_65/0.25)]">
      <div className="flex items-center gap-2 border-b border-line px-4 py-2.5">
        <span className="size-2.5 rounded-full bg-line-strong" />
        <span className="size-2.5 rounded-full bg-line-strong" />
        <span className="size-2.5 rounded-full bg-line-strong" />
        <span className="ml-2 truncate font-mono text-xs text-subtle">verify_conversion.sh · Snort sid 1:42886 → mmt-security rule 230</span>
      </div>
      <pre className="overflow-x-auto px-4 py-4 font-mono text-[12.5px] leading-[1.9] sm:text-[13px]">
        {EVIDENCE.map((line, i) => {
          const [head, ...rest] = line.split(" ");
          const isResult = head === "RESULT";
          return (
            <div key={line} className="animate-line" style={{ animationDelay: `${600 + i * 260}ms` }}>
              <span className={isResult ? "font-semibold text-signal" : "text-signal"}>{head}</span>{" "}
              <span className={isResult ? "font-semibold text-signal" : "text-ink"}>{rest.join(" ")}</span>
              {isResult && <span className="ml-1 inline-block h-[1.05em] w-[0.55em] translate-y-[0.15em] bg-signal/80 animate-blink" aria-hidden />}
            </div>
          );
        })}
      </pre>
      <figcaption className="border-t border-line px-4 py-2.5 text-xs text-subtle">
        Proof of work, from{" "}
        <a className="font-mono text-muted underline decoration-line-strong underline-offset-4 hover:text-ink hover:decoration-signal [overflow-wrap:anywhere]" href={`https://github.com/luongnv89/security-rule-generator/blob/HEAD/${EVIDENCE_PATH}`}>
          {EVIDENCE_PATH}
        </a>
      </figcaption>
    </figure>
  );
}

function Hero() {
  return (
    <div className="relative">
      <div className="bg-grid pointer-events-none absolute inset-0 -top-16" aria-hidden />
      <div className="relative mx-auto grid max-w-6xl grid-cols-[minmax(0,1fr)] gap-12 px-4 pb-20 pt-16 sm:px-6 md:pt-24 lg:grid-cols-[minmax(0,1.05fr)_minmax(0,1fr)] lg:items-center lg:gap-14">
        <div>
          <h1 className="animate-rise font-display text-[clamp(2.6rem,6.4vw,4.6rem)] font-bold leading-[0.98] tracking-[-0.04em] text-balance">
            Detection rules proven on attack and benign traces
          </h1>
          <p className="animate-rise mt-6 max-w-xl text-[17px] leading-relaxed text-muted text-pretty [animation-delay:120ms] sm:text-lg">
            An AI agent can write a Snort, Suricata or mmt-security rule in seconds, and nothing tells you whether it fires. SecRulgen's five agent skills treat a rule that only compiles as a draft: each one replays the rule on attack and benign traffic and reports what it saw.
          </p>
          <div className="animate-rise mt-8 flex flex-wrap gap-3 [animation-delay:220ms]">
            <Button asChild size="lg">
              <a href="docs.html#install">
                Install the five skills <ArrowRight />
              </a>
            </Button>
            <Button asChild size="lg" variant="outline">
              <a href="catalog.html">Browse the rule catalog</a>
            </Button>
          </div>
          <div className="animate-rise mt-10 flex items-baseline gap-4 border-t border-line pt-6 [animation-delay:320ms]">
            <p className="font-display text-5xl font-bold tracking-[-0.04em] text-ink">
              33<span className="text-muted">/36</span>
            </p>
            <p className="max-w-xs text-sm leading-snug text-muted">graded checks passed in eval iteration 5 (mmt-rule-generator v1.4, fresh unattended agent per eval)</p>
          </div>
        </div>
        <div className="animate-rise [animation-delay:380ms]">
          <EvidenceTerminal />
        </div>
      </div>
    </div>
  );
}

function Problem() {
  return (
    <Section id="problem" eyebrow="The problem" title="Writing the rule takes seconds. Proving it fires is the slow part, and these failures stay silent until traffic hits them." intro="Each one below was found while testing these skills.">
      <ul className="mt-12 grid gap-px overflow-hidden rounded-xl border border-line bg-line md:grid-cols-3">
        {SCENARIOS.map((s) => (
          <li key={s} className="flex flex-col gap-4 bg-ground p-6 transition-colors hover:bg-panel">
            <ShieldAlert className="size-5 text-danger" aria-hidden />
            <p className="text-[15.5px] leading-relaxed text-ink/90">
              <Rich text={s} />
            </p>
          </li>
        ))}
      </ul>
    </Section>
  );
}

function Agitate() {
  return (
    <section className="border-y border-line bg-panel/40">
      <div className="mx-auto grid max-w-6xl gap-10 px-4 py-20 sm:px-6 md:grid-cols-[0.9fr_1.1fr] md:py-24">
        <h2 className="font-display text-[clamp(1.9rem,4vw,2.9rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">
          In a ruleset, a rule that can never fire looks exactly like one that works.
        </h2>
        <ol className="flex flex-col divide-y divide-line border-l border-line">
          {CONSEQUENCES.map((c) => (
            <li key={c} className="relative py-5 pl-6 text-[15.5px] leading-relaxed text-muted first:pt-0 last:pb-0">
              <span className="absolute -left-px top-6 h-5 w-px bg-warn first:top-1" aria-hidden />
              <Rich text={c} />
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}

function Solution() {
  return (
    <Section id="solution" eyebrow="The skills" title="Five agent skills share one workflow: preflight, intake, research, design, feasibility, write, test, integrate, report, PR.">
      <div className="mt-12 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {FEATURES.map(({ icon: Icon, text }, i) => (
          <div key={text} className={`group rounded-xl border border-line bg-panel p-6 transition-colors hover:border-line-strong ${i === 0 ? "lg:col-span-2" : ""}`}>
            <Icon className="size-5 text-signal" aria-hidden />
            <p className="mt-4 text-[15.5px] leading-relaxed text-ink/90">{text}</p>
          </div>
        ))}
      </div>

      <div className="mt-6 overflow-hidden rounded-xl border border-line">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">The five skills</caption>
          <thead className="bg-panel text-subtle">
            <tr>
              <th scope="col" className="px-4 py-3 font-medium">Skill</th>
              <th scope="col" className="hidden px-4 py-3 font-medium sm:table-cell">Version</th>
              <th scope="col" className="px-4 py-3 font-medium">What it does</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {SKILLS.map((s) => (
              <tr key={s.name} className="transition-colors hover:bg-panel/60">
                <td className="px-4 py-3">
                  <a href={tree(`skills/${s.name}`)} className="font-mono text-[13px] text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal">
                    {s.name}
                  </a>
                </td>
                <td className="hidden px-4 py-3 font-mono text-[13px] text-muted sm:table-cell">{s.version}</td>
                <td className="px-4 py-3 text-muted">{s.what}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-10 rounded-xl border border-signal/30 p-6 md:p-8">
        <p className="text-sm font-medium text-signal">Why it beats alternatives</p>
        <p className="mt-3 max-w-3xl font-display text-xl leading-snug tracking-[-0.01em] text-ink md:text-2xl">
          A chat assistant hands you rule text. These skills hand you the rule, the traces it was replayed on and the alert counts, and they stop at PARTIAL when they cannot prove it.
        </p>
      </div>
    </Section>
  );
}

function HowItWorks() {
  return (
    <Section id="how-it-works" eyebrow="How it works" title="From a CVE id to a registered, tested rule">
      <ol className="relative mt-12 grid gap-8 md:grid-cols-4 md:gap-6">
        <span className="absolute left-5 top-5 hidden h-px w-[calc(100%-2.5rem)] bg-gradient-to-r from-signal/60 via-line-strong to-line md:block" aria-hidden />
        {STEPS.map(({ icon: Icon, text }) => (
          <li key={text} className="relative flex gap-4 md:flex-col">
            <span className="relative z-10 inline-flex size-10 shrink-0 items-center justify-center rounded-lg border border-line-strong bg-ground text-signal">
              <Icon className="size-5" aria-hidden />
            </span>
            <p className="text-[15px] leading-relaxed text-muted">
              <Rich text={text} />
            </p>
          </li>
        ))}
      </ol>
      <div className="mt-12">
        <Button asChild variant="outline" size="lg">
          <a href="docs.html">
            Read the install guide <ArrowRight />
          </a>
        </Button>
      </div>
    </Section>
  );
}

function Proof() {
  return (
    <section id="proof" className="border-y border-line bg-panel/40">
      <div className="mx-auto grid max-w-6xl gap-10 px-4 py-20 sm:px-6 md:py-24 lg:grid-cols-2">
        <figure className="flex flex-col justify-between rounded-xl border border-dashed border-line-strong p-6 md:p-8">
          <blockquote className="font-display text-xl leading-snug md:text-2xl">
            "<Gap>[proof needed — a quote from a detection engineer who used one of the skills]</Gap>"
          </blockquote>
          <figcaption className="mt-6 text-sm text-muted">
            — <Gap>[proof needed — name]</Gap>, <Gap>[proof needed — role]</Gap> at <Gap>[proof needed — company]</Gap>
          </figcaption>
        </figure>

        <div>
          <h2 className="font-display text-2xl font-semibold tracking-[-0.02em]">mmt-rule-generator evals, one fresh unattended agent per eval:</h2>
          <dl className="mt-6 grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-line bg-line">
            {[
              { k: "Iteration 1 (v1.0)", v: "48/63", d: "graded checks passed (80%), mean run time 734 s" },
              { k: "Iteration 5 (v1.4)", v: "33/36", d: "graded checks passed (92%), mean run time 342 s" },
            ].map((r, i) => (
              <div key={r.k} className="bg-ground p-5">
                <dt className="text-sm text-subtle">{r.k}</dt>
                <dd className={`mt-2 font-display text-4xl font-bold tracking-[-0.04em] ${i === 1 ? "text-signal" : "text-ink"}`}>{r.v}</dd>
                <dd className="mt-1 text-sm leading-snug text-muted">{r.d}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-6 text-[15px] leading-relaxed text-muted">
            Generated vs original mmt-security rules, alerts on the same pcaps: ARP spoofing 4 = 4, Log4Shell 1 = 1, data-in-SYN identical on 4 pcaps.
          </p>
        </div>
      </div>
    </section>
  );
}

function Faq() {
  return (
    <Section id="faq" eyebrow="FAQ" title="Questions engineers ask first">
      <div className="mt-10 divide-y divide-line border-y border-line">
        {FAQ.map((f) => (
          <details key={f.q} className="group">
            <summary className="flex cursor-pointer list-none items-center justify-between gap-6 py-5 text-left text-[16.5px] font-medium text-ink transition-colors hover:text-white [&::-webkit-details-marker]:hidden">
              {f.q}
              <Plus className="size-5 shrink-0 text-subtle transition-transform duration-200 group-open:rotate-45 group-open:text-signal" aria-hidden />
            </summary>
            <p className="max-w-3xl pb-6 text-[15.5px] leading-relaxed text-muted">
              <Rich text={f.a} />
            </p>
          </details>
        ))}
      </div>
    </Section>
  );
}

function FinalCta() {
  return (
    <section className="relative overflow-hidden border-t border-line">
      <div className="bg-grid pointer-events-none absolute inset-0 rotate-180" aria-hidden />
      <div className="relative mx-auto max-w-4xl px-4 py-24 text-center sm:px-6 md:py-32">
        <h2 className="font-display text-[clamp(2.1rem,5vw,3.6rem)] font-bold leading-[1.02] tracking-[-0.04em] text-balance">Ship rules with the traces that prove them</h2>
        <p className="mx-auto mt-6 max-w-2xl text-[17px] leading-relaxed text-muted text-pretty">
          Open source under Apache-2.0. Every result is a file you can re-run, and when a rule cannot be proven the report says PARTIAL and why.
        </p>
        <div className="mt-10 flex flex-wrap justify-center gap-3">
          <Button asChild size="lg">
            <a href="docs.html#install">
              Install the five skills <ArrowRight />
            </a>
          </Button>
          <Button asChild size="lg" variant="outline">
            <a href="catalog.html">
              Browse the rule catalog <ArrowUpRight />
            </a>
          </Button>
        </div>
      </div>
    </section>
  );
}

export default function Landing() {
  return (
    <Layout page="index">
      <Hero />
      <Problem />
      <Agitate />
      <Solution />
      <HowItWorks />
      <Proof />
      <Faq />
      <FinalCta />
    </Layout>
  );
}
