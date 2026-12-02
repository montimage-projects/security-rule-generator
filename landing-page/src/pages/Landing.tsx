import { ArrowRight, ArrowUpRight, Bot, Boxes, CircleCheck, FileCheck2, FlaskConical, GitCompareArrows, GitPullRequest, MessageSquareText, Plus, Radar, SearchCheck, ShieldAlert, SquareTerminal, Terminal, Workflow } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Layout, Section } from "@/components/Layout";
import { Rich } from "@/components/Rich";
import us26 from "@/generated/attack-us26.json";
import { ownHit } from "@/lib/attack-us26";

// What every rule goes through before it ships (README, skills/*/SKILL.md). The traces and the
// test details themselves are experiment detail: the catalog links to each run's folder on GitHub.
const TESTS = [
  { k: "Attack trace", d: "The rule must raise an alert on traffic that carries the attack." },
  { k: "Benign trace", d: "The rule must stay silent on normal traffic of the same protocol." },
  { k: "PARTIAL when unproven", d: "When a skill cannot prove both, it marks the rule PARTIAL and says why." },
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
  { icon: SearchCheck, text: "Before a rule ships, the generator searches public rulesets and external pcaps for the same attack, replays the closest existing rule on the same traces and reports a rule-by-rule comparison." },
  { icon: MessageSquareText, text: "Every rule explains how the attack works and which network signal detects it, with sources, and lists the MITRE ATT&CK techniques and CVEs it detects, with links." },
  { icon: Terminal, text: "Run headless, secrulegen does not take the model's word for COMPLETE. For mmt-rule-generator it compiles each rule with -Werror, reruns the attack-signal check and reads the report's Checks table; a failed check sets the run's checked status to PARTIAL." },
];

// Three ways to run the same skills (README "Command line and Python API", docs/api.md). Each card links to its docs.html section.
const WAYS = [
  {
    icon: Bot,
    title: "As an agent skill",
    text: "Install the six skills in Claude Code or any agent that loads skill folders, then type the skill's name in the target repository.",
    code: "/mmt-rule-generator CVE-2021-44228",
    href: "docs.html#skill",
    cta: "Install the skills",
  },
  {
    icon: SquareTerminal,
    title: "From the command line",
    text: "secrulegen runs the same skills with no interactive agent, on Anthropic, vLLM or another OpenAI-compatible server, or Ollama. JSON output and one exit code per status make it scriptable in CI.",
    code: "secrulegen run mmt-rule-generator CVE-2021-44228 --json --model ollama:<tag>",
    href: "docs.html#cli",
    cta: "Use the CLI",
  },
  {
    icon: Workflow,
    title: "Through the Python API",
    text: "Call RuleAgent from your own agent or pipeline, stream an event per step, answer approvals in code, or add build_graph() as a node in your LangGraph workflow.",
    code: 'agent.run("mmt-rule-generator", "CVE-2021-44228")',
    href: "docs.html#python-api",
    cta: "Use the Python API",
  },
];

const SKILLS = [
  { name: "mmt-rule-generator", version: "1.12.0", what: "Attack description, CVE or ATT&CK id → mmt-security XML rule" },
  { name: "snort-rule-generator", version: "1.4.0", what: "Attack description, CVE or ATT&CK id → Snort 3 rule" },
  { name: "suricata-rule-generator", version: "1.4.0", what: "Attack description, CVE or ATT&CK id → Suricata 7 rule" },
  { name: "mmt-rule-review", version: "1.3.0", what: "Complaint about a deployed mmt-security rule → fixed rule, with alert counts before and after" },
  { name: "suricata-to-mmt-rule", version: "1.3.0", what: "Suricata rule → mmt-security XML rule" },
  { name: "snort-to-mmt-rule", version: "1.3.0", what: "Snort 3 (or Snort 2) rule → mmt-security XML rule" },
];

const STEPS = [
  { icon: Terminal, text: "Install the six skills from the public repo with `npx skills` or `asm`, and add cyberlab for lab traffic." },
  { icon: MessageSquareText, text: "Start your agent in the target repo and type `/mmt-rule-generator CVE-2021-44228`, or paste a Snort or Suricata rule into a converter." },
  { icon: FlaskConical, text: "The skill researches the attack, checks the engine can see the fields, writes the rule and replays it on attack and benign traces." },
  { icon: GitPullRequest, text: "It registers the rule in the repo's test suite and writes a report. It opens a PR only when you said `PR: yes`." },
];

const FAQ = [
  { q: "Which agents can run the skills?", a: "Any agent that loads skill folders: install the skills under `~/.agents/skills/` or a project's `.claude/skills/`. The mmt-rule-generator evals ran on a Pi agent. With no such agent, run them with `secrulegen`, from the command line or from Python." },
  { q: "Can I plug it into my own agent workflow?", a: "Yes. From Python, `RuleAgent` runs a skill and returns its status, rule paths and evidence, `stream()` yields an event per step, and `build_graph()` returns the compiled LangGraph graph to add as a node. From anything else, run `secrulegen run <skill> <input> --json` and read the JSON and the exit code. Unattended runs never push, open a pull request or file an issue." },
  { q: "A deployed rule raises false alerts. Can a skill fix it?", a: "Yes, for mmt-security rules. Type `/mmt-rule-review review and fix the rule 56, there are so many false positive`: one sentence is enough, and a report file with evidence is better. The skill reproduces the problem, finding its own traces when you send none, explains the root cause and writes a fixed rule. A fix that lowers detection, or whose detection was not measured, is reported PARTIAL with the numbers, never COMPLETE." },
  { q: "Do I need Docker?", a: "Yes. MMT, Snort and Suricata run only inside Linux containers that the skills build and pin." },
  { q: "Where does the test traffic come from?", a: "From the cyberlab skill, which captures attack and benign traces in an isolated Docker lab. mmt-rule-generator can also use pcaps from the repo or public sources; without cyberlab it falls back to a crafted pcap labelled synthetic. The Snort and Suricata generators stop at PARTIAL instead of faking traffic." },
  { q: "What if the engine cannot see the field the rule needs?", a: "mmt-rule-generator writes a feature request for the MMT-DPI maintainers. The Snort and Suricata generators report a GAP, for example when the payload is inside TLS, instead of a rule that cannot fire." },
  { q: "Will it push code or open issues on its own?", a: "No. PR and issue actions need `PR: yes` or `Issue: yes` from you. That gate was added after a test run filed a real GitHub issue in unattended mode." },
  { q: "What has not been verified yet?", a: "The Snort and Suricata generators and both converters have self-tests and one end-to-end rule each, but their eval prompts have had no with-skill or baseline runs. mmt-rule-review has ten reviews, all PARTIAL and all on lab traffic, not field traffic, and its eval prompts have had no runs. mmt-rule-generator has no baseline runs either, and the real PR path (push and `gh pr create`) is untested." },
  { q: "How is it licensed?", a: "Apache-2.0. Third-party rules in the examples keep their own licence: Emerging Threats Open (BSD) and the Snort 3 Community Ruleset (GPL v2)." },
];

function TestedPanel() {
  return (
    <figure className="signal-edge overflow-hidden rounded-xl border border-line bg-panel shadow-[0_30px_80px_-40px_rgb(233_171_52/0.2)]">
      <div className="flex items-center gap-2 border-b border-line px-4 py-2.5">
        <FileCheck2 className="size-4 text-signal" aria-hidden />
        <span className="text-xs text-subtle">Before a rule ships</span>
      </div>
      <p className="px-5 pt-5 font-display text-xl font-semibold leading-snug text-ink">Every rule is tested on attack and benign traces before it ships.</p>
      <ul role="list" className="mt-2 divide-y divide-line px-5">
        {TESTS.map((t) => (
          <li key={t.k} className="flex gap-3 py-4">
            <CircleCheck className="mt-0.5 size-4 shrink-0 text-signal" aria-hidden />
            <div>
              <p className="text-[15px] font-medium text-ink">{t.k}</p>
              <p className="mt-0.5 text-sm leading-relaxed text-muted">{t.d}</p>
            </div>
          </li>
        ))}
      </ul>
      <figcaption className="border-t border-line px-5 py-3.5 text-sm leading-relaxed text-muted">
        The traces and test details are public: open a rule in the{" "}
        <a className="text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal" href="catalog.html">
          rule catalog
        </a>{" "}
        and choose Run files.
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
            An AI agent can write a Snort, Suricata or mmt-security rule in seconds, and nothing tells you whether it fires. SecRuleGen's six agent skills treat a rule that only compiles as a draft: each one replays the rule on attack and benign traffic and reports what it saw. Run them in your coding agent, from the command line, or through the Python API.
          </p>
          <div className="animate-rise mt-8 flex flex-wrap gap-3 [animation-delay:220ms]">
            <Button asChild size="lg">
              <a href="docs.html#install">
                Get the six skills <ArrowRight />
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
          <TestedPanel />
        </div>
      </div>
    </div>
  );
}

function Ways() {
  return (
    <section id="ways" aria-labelledby="ways-title" className="border-y border-line bg-panel/40">
      <div className="mx-auto max-w-6xl px-4 py-16 sm:px-6 md:py-20">
        <div className="max-w-3xl">
          <p className="text-sm font-medium text-signal">Three ways to run it</p>
          <h2 id="ways-title" className="mt-3 font-display text-[clamp(1.7rem,3.6vw,2.5rem)] font-semibold leading-[1.08] tracking-[-0.03em] text-balance">
            In your agent, from a terminal or inside your own agentic workflow
          </h2>
          <p className="mt-4 text-[16px] leading-relaxed text-muted text-pretty">
            All three run the same skill workflow and end with the same rule, report and evidence.
          </p>
        </div>
        <ul role="list" className="mt-10 grid gap-4 md:grid-cols-3">
          {WAYS.map(({ icon: Icon, title, text, code, href, cta }) => (
            <li key={title}>
              <a href={href} className="group flex h-full flex-col rounded-xl border border-line bg-ground p-6 transition-colors hover:border-signal/50">
                <Icon className="size-6 text-signal" aria-hidden />
                <h3 className="mt-4 font-display text-xl font-semibold tracking-[-0.02em] text-ink">{title}</h3>
                <p className="mt-2 flex-1 text-[15px] leading-relaxed text-muted">{text}</p>
                <code className="mt-5 block rounded-md border border-line bg-panel px-3 py-2 font-mono text-[12.5px] text-ink [overflow-wrap:anywhere]">{code}</code>
                <span className="mt-5 inline-flex items-center gap-1.5 text-sm font-medium text-ink">
                  {cta}
                  <ArrowRight className="size-4 text-subtle transition-transform group-hover:translate-x-0.5 group-hover:text-signal" aria-hidden />
                </span>
              </a>
            </li>
          ))}
        </ul>
      </div>
    </section>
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
    <Section id="solution" eyebrow="The skills" title="Six agent skills. Five write or convert a rule in one workflow: preflight, intake, research, design, feasibility, write, test, integrate, report, PR." intro="The sixth closes the loop: when a deployed rule raises false alerts or misses an attack, mmt-rule-review reproduces the problem, fixes the rule and reports the alert counts before and after.">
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
          <caption className="sr-only">The six skills</caption>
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
                  <span className="font-mono text-[13px] text-ink">{s.name}</span>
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

// The ATT&CK US26 card's numbers come from the run's evidence (scripts/build-attack-us26-data.mjs).
function AttackUs26Card() {
  const n = us26.captures.length;
  const hit = (rs: string, cap: string) => us26.detection.some((d) => d.capture === cap && d.ruleset === rs && d.detected);
  const caps = us26.captures.map((c) => c.name);
  const ours = ["snort", "suricata", "mmt"];
  const union = caps.filter((c) => ours.some((rs) => hit(rs, c))).length;
  const ownUnion = caps.filter((c) => (["snort", "suricata", "mmt"] as const).some((rs) => ownHit(us26.fired, rs, c))).length;
  const det = (rs: string) => caps.filter((c) => hit(rs, c)).length;
  const fpr = (rs: string) => new Intl.NumberFormat("en-US", { maximumSignificantDigits: 3, useGrouping: false }).format(us26.fp.find((f) => f.ruleset === rs)!.fpr);
  const rules = us26.rules.mmt.length + us26.rules.snort.length + us26.rules.suricata.length;
  return (
    <a href="attack-us26.html" className="group mt-4 flex items-start justify-between gap-6 rounded-xl border border-line bg-ground p-5 transition-colors hover:border-line-strong">
      <span>
        <span className="text-sm font-medium text-signal">Case study · ATT&amp;CK NetworkEnterprise-US26 (pilot)</span>
        <span className="mt-1.5 block text-[15.5px] leading-relaxed text-ink/90">
          {rules} rules written blind from ATT&amp;CK ids for the {n} of {us26.datasetCaptures} pcaps the dataset publishes, next to the paper&apos;s Snort + ET results: our three engines together detect {union}/{n} pcaps, {ownUnion}/{n} by the rule written for the technique (ET Open default {det("et2-default")}/{n}, max {det("et2-max")}/{n}), with a benign-flow FPR of {fpr("snort")} (Snort 3), {fpr("suricata")} (Suricata) and {fpr("mmt")} (MMT) against {fpr("et2-default")} for ET Open default.
        </span>
      </span>
      <ArrowRight className="mt-1 size-5 shrink-0 text-subtle transition-colors group-hover:text-signal" aria-hidden />
    </a>
  );
}

function Proof() {
  return (
    <section id="proof" className="border-y border-line bg-panel/40">
      <div className="mx-auto max-w-6xl px-4 py-20 sm:px-6 md:py-24">
        <div className="max-w-3xl">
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
          <a href="tii-ssrc-23.html" className="group mt-8 flex items-start justify-between gap-6 rounded-xl border border-line bg-ground p-5 transition-colors hover:border-line-strong">
            <span>
              <span className="text-sm font-medium text-signal">Case study · TII-SSRC-23</span>
              <span className="mt-1.5 block text-[15.5px] leading-relaxed text-ink/90">62 rules for a published intrusion dataset, replayed on 43.6M packets in three engines and scored against its flow labels: flow recall 0.997 for mmt-security when an alert covers its host pair, with no benign flow flagged.</span>
            </span>
            <ArrowRight className="mt-1 size-5 shrink-0 text-subtle transition-colors group-hover:text-signal" aria-hidden />
          </a>
          <a href="kitsune.html" className="group mt-4 flex items-start justify-between gap-6 rounded-xl border border-line bg-ground p-5 transition-colors hover:border-line-strong">
            <span>
              <span className="text-sm font-medium text-signal">Case study · Kitsune (NDSS 2018)</span>
              <span className="mt-1.5 block text-[15.5px] leading-relaxed text-ink/90">30 rules written blind for the nine Kitsune attacks, scored per packet against the paper&apos;s Suricata + Emerging Threats baseline (AUC 0.5 on eight attacks, 0.73 on SSL Renegotiation): our Snort rules reach 0.999 on OS Scan and 1.000 on SSDP Flood, MMT 0.862 on Video Injection, with six public rulesets re-run for comparison.</span>
            </span>
            <ArrowRight className="mt-1 size-5 shrink-0 text-subtle transition-colors group-hover:text-signal" aria-hidden />
          </a>
          <AttackUs26Card />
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
        <h2 className="font-display text-[clamp(2.1rem,5vw,3.6rem)] font-bold leading-[1.02] tracking-[-0.04em] text-balance">Ship rules tested on attack and benign traces</h2>
        <p className="mx-auto mt-6 max-w-2xl text-[17px] leading-relaxed text-muted text-pretty">
          Apache-2.0, open source on GitHub. Every result is a file you can re-run, and when a rule cannot be proven the report says PARTIAL and why.
        </p>
        <div className="mt-10 flex flex-wrap justify-center gap-3">
          <Button asChild size="lg">
            <a href="docs.html#install">
              Get the six skills <ArrowRight />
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
      <Ways />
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
