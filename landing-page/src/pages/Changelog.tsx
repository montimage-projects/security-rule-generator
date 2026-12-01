import { Layout } from "@/components/Layout";
import { DocPage } from "@/components/Prose";
import { Gap } from "@/components/Rich";
import { CONTACT } from "@/lib/site";

type Group = "New" | "Improved" | "Fixed" | "Action needed";
const RELEASES: { version: string; date?: string; groups: Partial<Record<Group, string[]>> }[] = [
  {
    version: "v0.2.0",
    date: "2026-12-01",
    groups: {
      New: [
        "Review and fix a deployed mmt-security rule from a field report with the new mmt-rule-review skill: it reproduces the false alert or missed attack on lab traffic, fixes the rule, and proves the fix keeps detection and leaves other rules alone.",
        "Run the skills without an interactive agent with secrulegen, a Python API and command-line tool that works with Anthropic, vLLM and other OpenAI-compatible servers, and Ollama, unattended or interactive.",
        "Every generated or reviewed rule now explains how the attack works and which network signal detects it, with sources.",
        "Every rule now lists the MITRE ATT&CK techniques and CVEs it detects, with links.",
        "mmt-rule-generator suggests related CAPEC attack patterns as variants, tests two or three candidate designs for rate and threshold rules, and scores alerts per flow against a labelled dataset.",
        "secrulegen can cap output tokens and set a request timeout for each model call; a reply cut at the limit is continued automatically.",
        "secrulegen checks a reported COMPLETE itself (the rule compiles, the explanation is present, every check passed, the labs were reachable) and shows the checked status next to the reported one.",
        "Recorded agent runs keep every rule, check file and trace they created, even when a run ends without a report, and can use the host Docker socket so lab traffic starts.",
        "New worked examples: reviews of ten rules (SSH brute force, scans, SYN flood, Log4Shell, DICOM, fragments, HTTP flood and more), a triage of the 94 rules in the mmt-security fork, and recorded agent runs with Anthropic and with a local model on an NVIDIA DGX Spark.",
        "The rule catalog lists every engine's rules and marks reviewed rules with their origin and review status.",
      ],
      Improved: [
        "The rule-syntax reference now documents engine behaviour that surprised rule authors: counters that are parsed but not applied, the TCP flag zero filter, and how many alerts a multi-event rule fires.",
      ],
      Fixed: [
        "secrulegen no longer stops without a report when the model returns an empty turn; it asks the model to continue, up to three times.",
        "The 12-hour-clock warning in the flow metrics only names timestamps it actually read, and stays quiet when there are none.",
        "The install steps and links on this site now work for visitors: the private skills bundle is offered on request instead of a link to a page you cannot open.",
        "This site shows the current version of each skill.",
      ],
    },
  },
  {
    version: "v0.1.0 — first release",
    date: "2026-11-20",
    groups: {
      New: [
        "Generate a tested mmt-security rule from an attack description, CVE or ATT&CK id.",
        "Generate tested Snort 3 and Suricata 7 rules from the same inputs.",
        "Convert your existing Snort or Suricata rules into mmt-security rules.",
        "Get lab traffic automatically from the cyberlab skill — or from a local cyberlab checkout when the dependency manager cannot provide it.",
        "Compare a generated rule against your existing ruleset and replay external traces before you ship it.",
        "Follow worked end-to-end examples, including three-engine evaluations of the TII-SSRC-23 and Cisco Expressway CVE-2026-76466 attacks benchmarked against public rulesets.",
        "Browse the skills and generated rules on the new landing page and rule catalog.",
      ],
      Improved: [
        "The skills now check their test engine and dependencies up front, so setup problems are reported clearly instead of failing mid-run.",
      ],
      Fixed: [
        "Suricata-to-mmt conversion no longer mislabels size and port options on ICMP, UDP and IP rules.",
        "Snort rules written with old-style modifiers are now rejected with a clear message instead of failing inside the test container.",
        "Stale test expectations can no longer silently pass, and a mismatched test engine is reported instead of crashing.",
      ],
    },
  },
  {
    version: "Four new skills, 1.0.0",
    groups: {
      New: [
        "Write tested Snort 3 rules with snort-rule-generator, linted and replayed in a pinned Snort 3.7.3.0 container.",
        "Write tested Suricata 7 rules with suricata-rule-generator, linted and replayed in a pinned Suricata 7.0.17 container.",
        "Convert a Suricata rule to mmt-security with suricata-to-mmt-rule, verified by replaying both engines on the same traces.",
        "Convert a Snort 3 or Snort 2 rule to mmt-security with snort-to-mmt-rule, verified the same way.",
      ],
      Improved: ["suricata-to-mmt-rule grades dsize, bsize and ports per protocol.", "All five skills live under one repository, security-rule-generator, in skills/."],
    },
  },
  { version: "mmt-rule-generator 1.6.0", groups: { New: ["Lab traffic comes from the cyberlab skill: attack and benign traces captured in an isolated Docker lab, with provenance."] } },
  { version: "mmt-rule-generator 1.5.1", groups: { Improved: ["macOS and Docker prerequisites are documented, since MMT runs only in Linux containers."] } },
  {
    version: "mmt-rule-generator 1.5.0",
    groups: { Improved: ["The rule id is reserved at intake, in Step 1.", "A rule that relies on a workaround is capped at PARTIAL.", "The run checks for stray files left in the repository."] },
  },
];

export default function Changelog() {
  return (
    <Layout page="changelog">
      <DocPage
        title="Changelog"
        lead={
          <>
            What changed in each skill release, newest first. Older history is{" "}
            <a href={CONTACT} className="text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal">
              available on request
            </a>
            .
          </>
        }
      >
        <ol className="relative space-y-14 border-l border-line pl-8">
          {RELEASES.map((r, i) => (
            <li key={r.version} className="relative">
              <span className={`absolute -left-[37px] top-2 size-2.5 rounded-full border-2 ${i === 0 ? "border-signal bg-ground" : "border-line-strong bg-ground"}`} aria-hidden />
              <h2 className="font-display text-2xl font-semibold tracking-[-0.02em]">{r.version}</h2>
              <p className="mt-1 text-sm text-subtle">
                {r.date ?? <Gap>[proof needed — release date]</Gap>}
              </p>
              <div className="mt-5 space-y-5">
                {(Object.keys(r.groups) as Group[]).map((g) => (
                  <div key={g}>
                    <h3 className={`text-sm font-semibold ${g === "New" ? "text-signal" : "text-ink"}`}>{g}</h3>
                    <ul className="mt-2 space-y-1.5 text-[15.5px] leading-relaxed text-muted">
                      {r.groups[g]!.map((item) => (
                        <li key={item} className="flex gap-2.5">
                          <span className="mt-[0.7em] h-px w-2.5 shrink-0 bg-line-strong" aria-hidden />
                          {item}
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            </li>
          ))}
        </ol>
      </DocPage>
    </Layout>
  );
}
