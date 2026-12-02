import { Bot, SquareTerminal, Workflow } from "lucide-react";
import { Layout } from "@/components/Layout";
import { CodeBlock } from "@/components/CodeBlock";
import { DocPage, DocSection, Toc } from "@/components/Prose";
import { Rich } from "@/components/Rich";

// The skills repository is public: these are the README's install commands.
const REPO = "https://github.com/montimage-projects/security-rule-generator";
const API_REF = `${REPO}/blob/main/docs/api.md`;
// cyberlab is installed from montimage-projects/cyberlab.
const NPX = `# All six skills, for Claude Code, available in every project
npx skills add montimage-projects/security-rule-generator --skill '*' -a claude-code -g -y`;

const ASM = `# All six skills, for Claude Code, available in every project
asm install github:montimage-projects/security-rule-generator --all -p claude -s global -y`;

const COMMANDS = [
  { name: "mmt-rule-generator", usage: "/mmt-rule-generator <attack description | CVE-id | ATT&CK id | URL>", where: "an mmt-security checkout" },
  { name: "snort-rule-generator", usage: "/snort-rule-generator <attack description | CVE-… | T…>", where: "a rules repo: a git repo with a `.snort-rule-generator` marker or `rules/*.rules`" },
  { name: "suricata-rule-generator", usage: "/suricata-rule-generator <attack description | CVE-… | T…>", where: "a rules repo: a git repo with a `.suricata-rule-generator` marker or `rules/*.rules`" },
  { name: "suricata-to-mmt-rule", usage: "/suricata-to-mmt-rule <Suricata rule text | rules file [sid N]>", where: "an mmt-security checkout" },
  { name: "snort-to-mmt-rule", usage: "/snort-to-mmt-rule <Snort rule text | rules file [sid N]>", where: "an mmt-security checkout" },
  { name: "mmt-rule-review", usage: "/mmt-rule-review <one sentence | report.json>", where: "an mmt-security checkout" },
];

// secrulegen commands and code, copied from the README's "Command line and Python API", docs/api.md and docs/DEPLOYMENT.md.
const CLI_INSTALL = String.raw`# secrulegen is not on PyPI: install it from a clone (Python 3.11 or later)
git clone https://github.com/montimage-projects/security-rule-generator
cd security-rule-generator
uv tool install .          # or: pipx install .`;

const CLI_RUN = String.raw`secrulegen list            # the six skills: name, version, description
secrulegen doctor          # what is missing on this machine, with a fix hint for each item
secrulegen run mmt-rule-generator CVE-2021-44228 --unattended --json \
  --model anthropic:<model-id> --checkout ~/mmt-security --work ./work/run1`;

const CLI_IMAGE = String.raw`docker build -t secrulegen:dev .
mkdir -p work
docker run --rm --add-host=host.docker.internal:host-gateway \
  -v "$PWD/work:/work" -e OLLAMA_HOST=http://host.docker.internal:11434 \
  secrulegen:dev run mmt-rule-generator CVE-2021-44228 --unattended --json \
  --model ollama:<tag> --work /work/run1`;

const API_RUN = String.raw`from secrulegen import RuleAgent

agent = RuleAgent(
    model="anthropic:<model-id>",        # or "ollama:<tag>", or a LangChain chat model object
    checkout="~/mmt-security",
    work_dir="./work/run1",
    mode="unattended",
)
result = agent.run("mmt-rule-generator", "CVE-2021-44228")
print(result.status, result.rules, result.report_path)`;

const API_STREAM = String.raw`for event in agent.stream("mmt-rule-generator", "CVE-2021-44228"):
    print(event.type, event.step, event.name)   # run_started, step, command, ...
result = agent.result`;

const API_QUESTION = String.raw`from secrulegen import Question, RuleAgent

def on_question(question: Question) -> str:
    if question.kind == "approval":          # question.command is the shell command
        return "no"
    return question.recommended_answer or "yes"

agent = RuleAgent(model="ollama:<tag>", checkout="~/mmt-security", on_question=on_question)`;

const API_GRAPH = String.raw`from langgraph.graph import END, START, MessagesState, StateGraph
from secrulegen import build_graph

rule_agent = build_graph(
    "ollama:<tag>", checkout="/abs/mmt-security", work_dir="/abs/work/run1", mode="unattended"
)

parent = StateGraph(MessagesState)
parent.add_node("rule_agent", rule_agent)
parent.add_edge(START, "rule_agent")
parent.add_edge("rule_agent", END)
app = parent.compile()`;

const MODELS = [
  { p: "Anthropic", ex: "--model anthropic:<model-id> --api-key-file /run/secrets/anthropic.key (or ANTHROPIC_API_KEY)" },
  { p: "vLLM, or another OpenAI-compatible server", ex: "--model openai:<served-model-name> --base-url http://vllm:8000/v1 --context-window 32768" },
  { p: "Ollama", ex: "--model ollama:<tag> --num-ctx 32768, with OLLAMA_HOST or --base-url for the server" },
];

const EXIT_CODES = [
  ["0", "COMPLETE"],
  ["1", "PARTIAL"],
  ["2", "BLOCKED"],
  ["3", "WONT_FIX"],
  ["4", "NO_REPORT: the run wrote no report"],
  ["5", "ERROR"],
  ["6", "WAITING: an interactive run stopped at a question"],
  ["64", "usage error"],
];

const WAYS = [
  {
    id: "skill",
    icon: Bot,
    title: "As an agent skill",
    best: "Working in Claude Code or any agent that loads skill folders.",
    need: "An agent, Docker, and `npx skills` or `asm` to install the skills.",
    start: "/mmt-rule-generator CVE-2021-44228",
    back: "A rule, its `report.md` and the evidence, in the repository you started the agent in.",
  },
  {
    id: "cli",
    icon: SquareTerminal,
    title: "From the command line",
    best: "Scripts, CI jobs and batch runs, with no interactive agent.",
    need: "Python 3.11 or later (or the container image), a model via `--model`, and Docker.",
    start: "secrulegen run mmt-rule-generator CVE-2021-44228 --json --model ollama:<tag>",
    back: "The same report and evidence, a JSON result on stdout and an exit code per status.",
  },
  {
    id: "python-api",
    icon: Workflow,
    title: "Through the Python API",
    best: "Your own agent, pipeline or LangGraph application.",
    need: "The same as the command line: `secrulegen` installed from a clone, a model via `--model`, and Docker.",
    start: 'RuleAgent(...).run("mmt-rule-generator", "CVE-2021-44228")',
    back: "A `RunResult` (status, rule paths, evidence, checks) and a stream of step events.",
  },
];

const TOC = [
  { id: "ways", label: "Three ways to run it" },
  { id: "skill", label: "As an agent skill" },
  { id: "requirements", label: "Requirements", sub: true },
  { id: "install", label: "Install", sub: true },
  { id: "configure", label: "Configure", sub: true },
  { id: "first-run", label: "First run", sub: true },
  { id: "commands", label: "Commands", sub: true },
  { id: "review", label: "Review a deployed rule", sub: true },
  { id: "cli", label: "From the command line" },
  { id: "cli-install", label: "Install", sub: true },
  { id: "cli-run", label: "Run a skill", sub: true },
  { id: "container", label: "Container image", sub: true },
  { id: "python-api", label: "Through the Python API" },
  { id: "api-run", label: "RuleAgent", sub: true },
  { id: "langgraph", label: "In a LangGraph workflow", sub: true },
  { id: "other-workflows", label: "From any other workflow", sub: true },
  { id: "uninstall", label: "Uninstall" },
];

function Part({ id, n, title, intro }: { id: string; n: number; title: string; intro: string }) {
  return (
    <div id={id} className="scroll-mt-24 border-t border-line pt-10">
      <p className="text-sm font-medium text-signal">Way {n} of 3</p>
      <h2 className="mt-2 font-display text-3xl font-semibold tracking-[-0.03em] text-ink">{title}</h2>
      <p className="mt-4 text-[15.5px] leading-relaxed text-muted">
        <Rich text={intro} />
      </p>
    </div>
  );
}

export default function Docs() {
  return (
    <Layout page="docs">
      <DocPage
        title="Getting started"
        lead="SecRuleGen's six skills run three ways: inside your coding agent as skills, from the command line, or from Python inside your own agent workflow. All three run the same SKILL.md workflow and end with the same rule, report and evidence."
        aside={<Toc items={TOC} />}
      >
        <DocSection id="ways" title="Three ways to run it">
          <div className="grid gap-4">
            {WAYS.map(({ id, icon: Icon, title, best, need, start, back }) => (
              <a key={id} href={`#${id}`} className="group block rounded-xl border border-line bg-panel p-5 transition-colors hover:border-line-strong">
                <span className="flex items-center gap-2.5">
                  <Icon className="size-5 text-signal" aria-hidden />
                  <span className="font-display text-lg font-semibold text-ink">{title}</span>
                </span>
                <dl className="mt-3 grid gap-x-4 gap-y-1.5 text-[15px] sm:grid-cols-[7rem_minmax(0,1fr)]">
                  <dt className="text-subtle">Best for</dt>
                  <dd className="text-ink/90">{best}</dd>
                  <dt className="text-subtle">You need</dt>
                  <dd className="text-ink/90"><Rich text={need} /></dd>
                  <dt className="text-subtle">Start a run</dt>
                  <dd className="min-w-0"><code className="font-mono text-[13px] text-ink [overflow-wrap:anywhere]">{start}</code></dd>
                  <dt className="text-subtle">You get back</dt>
                  <dd className="text-ink/90"><Rich text={back} /></dd>
                </dl>
              </a>
            ))}
          </div>
          <p>
            <Rich text="Every tool that can start a process can drive the command line: read the JSON on stdout and the exit code. Python code, LangGraph applications in particular, can call the API directly. Docker is needed in every case: MMT, Snort and Suricata only run inside Linux containers." />
          </p>
        </DocSection>

        <Part id="skill" n={1} title="As an agent skill" intro="Install the six skills into an agent that loads skill folders, add cyberlab for lab traffic, and type the skill's name in the repository it works on. The agent asks you at the intake and before the design, and opens a pull request only when you say `PR: yes`." />

        <DocSection level={3} id="requirements" title="Requirements">
          <ul className="list-disc space-y-2 pl-5 marker:text-subtle">
            <li><Rich text="The six skills, from the public repository — see [Install](#install). Each skill is a folder with a `SKILL.md`, its scripts and its docs." /></li>
            <li>Docker. MMT, Snort and Suricata only run inside Linux containers that the skills build and pin.</li>
            <li><Rich text="An agent such as Claude Code, that loads skills from `~/.agents/skills/` or a project's `.claude/skills/`. No such agent? Use the [command line](#cli) or the [Python API](#python-api)." /></li>
            <li><Rich text="Node.js 22.20 or later for `npx skills`, or [asm (agent-skill-manager)](https://github.com/luongnv89/asm), to install the skills and cyberlab." /></li>
          </ul>
        </DocSection>

        <DocSection level={3} id="install" title="Install">
          <h4 className="pt-2 font-display text-lg font-semibold text-ink">The six skills</h4>
          <p>
            <Rich text="The skills are public in [montimage-projects/security-rule-generator](https://github.com/montimage-projects/security-rule-generator): mmt-rule-generator, snort-rule-generator, suricata-rule-generator, suricata-to-mmt-rule, snort-to-mmt-rule and mmt-rule-review. Install all six with either tool:" />
          </p>
          <CodeBlock code={NPX} title="npx skills" label="Install the skills with npx skills" />
          <CodeBlock code={ASM} title="asm" label="Install the skills with asm" />
          <h4 className="pt-2 font-display text-lg font-semibold text-ink">cyberlab, for lab traffic</h4>
          <p><Rich text="cyberlab gives every skill its lab traffic: install it with either [npx skills](https://www.npmjs.com/package/skills) or `asm`. At run time the skills lease it with `asm deps` when the subcommand exists (asm 2.7.0 does not have it); otherwise they use a local checkout — `CYBERLAB_DIR` first, then a `cyberlab/` directory next to the pinned repository." /></p>
          <CodeBlock code="npx skills add montimage-projects/cyberlab --skill cyberlab" title="npx skills" label="Install cyberlab with npx skills" />
          <CodeBlock code="asm install github:montimage-projects/cyberlab --path skills/cyberlab" title="asm" label="Install cyberlab with asm" />
        </DocSection>

        <DocSection level={3} id="configure" title="Configure">
          <ul className="list-disc space-y-2 pl-5 marker:text-subtle">
            <li><Rich text="Install globally (`-g` / `-s global`) to make the skills available in every project, or without it into the current project only." /></li>
            <li>
              <Rich text="**The converters and the review skill reuse the generators' scripts.** `suricata-to-mmt-rule` and `mmt-rule-review` need `mmt-rule-generator`; `snort-to-mmt-rule` needs `mmt-rule-generator` and `snort-rule-generator`. They look for them next to themselves, then in `~/.agents/skills/`. The simplest setup is to install all six skills together." />
            </li>
          </ul>
        </DocSection>

        <DocSection level={3} id="first-run" title="First run">
          <p>
            <Rich text="Start your agent inside the repository the skill works on (an mmt-security checkout for the `mmt` skills, a rules repo with `rules/`, `tests/` and `labs/` for the Snort and Suricata generators) and type `/<skill-name>`, for example:" />
          </p>
          <CodeBlock code="/mmt-rule-generator CVE-2021-44228" title="agent prompt" label="First-run agent prompt" />
          <p><Rich text="Each skill's `docs/README.md` covers its inputs, outputs and options." /></p>
        </DocSection>

        <DocSection level={3} id="commands" title="Commands">
          <div className="space-y-5">
            {COMMANDS.map((c) => (
              <div key={c.name}>
                <p className="mb-2 text-sm">
                  <span className="font-mono text-ink">{c.name}</span>{" "}
                  <span className="text-subtle">— run inside <Rich text={c.where} />; <span className="font-mono">{c.name}/docs/README.md</span> in the repository covers inputs, outputs and options</span>
                </p>
                <CodeBlock code={c.usage} title="usage" label={`usage: ${c.name}`} />
              </div>
            ))}
          </div>
        </DocSection>

        <DocSection level={3} id="review" title="Review a deployed rule">
          <p>
            <Rich text="When a deployed mmt-security rule raises false alerts or misses an attack, `mmt-rule-review` audits it and fixes it. One sentence that names the rule and the complaint is enough:" />
          </p>
          <CodeBlock code="/mmt-rule-review review and fix the rule 56, there are so many false positive" title="agent prompt" label="Review request in one sentence" />
          <p>
            <Rich text="The skill reads the rule and reproduces the problem. When you send no trace it finds its own: the stock check captures of mmt-security, lab traffic from cyberlab, and traces crafted for one hypothesis. It explains the root cause, writes a fixed rule and replays the original and the fixed rule on the same traces. It handles false positives and false negatives." />
          </p>
          <p>
            <Rich text="A report file with evidence makes the review faster and its result stronger. It is a JSON file in which only `schema_version`, `rule.id` and `report.type` are required. The schema is `skills/mmt-rule-review/assets/rule-feedback.schema.json` in the repository, next to two examples: `rule-feedback.minimal.json` (the one-sentence case) and `rule-feedback.example.json` (a full report)." />
          </p>
          <CodeBlock code="/mmt-rule-review report.json" title="agent prompt" label="Review request with a report file" />
          <p>Every review ends with one of three statuses:</p>
          <ul className="list-disc space-y-2 pl-5 marker:text-subtle">
            <li><Rich text="**COMPLETE**: the reported problem is gone, every attack trace raises at least as many alerts as before, and the other rules' alerts are unchanged." /></li>
            <li><Rich text="**PARTIAL**: a fixed rule is delivered, but on at least one trace it detects less than the original, still raises a false alert, or was not measured." /></li>
            <li><Rich text="**WONT_FIX**: the problem was not reproduced, or no fix could be proven. The rule is left unchanged, and the report says what was tried and what to tune or send." /></li>
          </ul>
          <p>
            <Rich text="A fix that lowers detection, or whose detection was not measured, is never reported COMPLETE: it is PARTIAL, and the report gives the alert counts before and after. Ten reviews are in the" />{" "}
            <a className="text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal" href="catalog.html">
              rule catalog
            </a>
            : rules 1, 25, 40, 44, 56, 77, 214, 229, 309 and 313.
          </p>
        </DocSection>


        <Part id="cli" n={2} title="From the command line" intro="`secrulegen` runs the same skills with no interactive coding agent. It is a LangGraph application built with LangChain Deep Agents: the agent reads the `SKILL.md` folders as they are, runs their scripts through a shell and writes the same `report.md` a coding agent would. It works with Anthropic, vLLM or another OpenAI-compatible server, and Ollama." />

        <DocSection level={3} id="cli-install" title="Install">
          <p><Rich text="`secrulegen` is not published on PyPI. Install it from a clone with `uv` or `pipx`; the wheel carries a copy of `skills/`, so the installed tool lists the six skills with no checkout." /></p>
          <CodeBlock code={CLI_INSTALL} title="shell" label="Install secrulegen" />
          <p><Rich text="MMT builds on Linux only. On macOS and Windows, run the skills in the [container image](#container)." /></p>
        </DocSection>

        <DocSection level={3} id="cli-run" title="Run a skill">
          <CodeBlock code={CLI_RUN} title="shell" label="Run a skill with secrulegen" />
          <p><Rich text="`--model` (or `SECRULEGEN_MODEL`) takes `PROVIDER:MODEL`; no model is built in." /></p>
          <div className="overflow-x-auto rounded-lg border border-line">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Model providers</caption>
              <thead className="bg-panel text-subtle">
                <tr>
                  <th scope="col" className="px-4 py-2.5 font-medium">Provider</th>
                  <th scope="col" className="px-4 py-2.5 font-medium">Example</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {MODELS.map((m) => (
                  <tr key={m.p}>
                    <td className="px-4 py-2.5 align-top text-ink">{m.p}</td>
                    <td className="px-4 py-2.5 font-mono text-[12.5px] text-muted [overflow-wrap:anywhere]">{m.ex}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p>
            <Rich text="**Run modes.** `--unattended` (the default with `--json`) logs each question to `$WORK/questions.md` with the recommended answer, which is used, and never pushes, opens a pull request or files an issue. `--interactive` asks each question on the terminal, and asks again before any push, pull request or issue. A run left waiting continues with `secrulegen resume --work DIR --model PROVIDER:MODEL --answer TEXT`." />
          </p>
          <p><Rich text="**Exit codes.** The exit code gives the result, so a script or CI job can branch on it:" /></p>
          <ul className="grid gap-x-6 gap-y-1 font-mono text-[13px] sm:grid-cols-2">
            {EXIT_CODES.map(([code, what]) => (
              <li key={code}>
                <span className="inline-block w-7 text-ink">{code}</span> <span className="text-muted">{what}</span>
              </li>
            ))}
          </ul>
          <p>
            <Rich text="For `mmt-rule-generator`, a reported COMPLETE is checked by the runner itself: it compiles each rule with `-Werror`, reruns the attack-signal check, reads the report's Checks table and checks that Docker is reachable. A failed check sets `checked_status` to PARTIAL." />
          </p>
        </DocSection>

        <DocSection level={3} id="container" title="Container image">
          <p><Rich text="The usual way to run is the image: it holds MMT-DPI, a built mmt-security checkout, cyberlab and the six skills, with `secrulegen` as its entry point. No image is published to a registry: build it from the repository." /></p>
          <CodeBlock code={CLI_IMAGE} title="shell" label="Build and run the secrulegen image" />
          <p>
            <Rich text="**The container is the sandbox.** The agent runs shell commands with no isolation of its own, as the user that runs `secrulegen`. Run it in the container, one run per container, and never on a shared host. Without the host's Docker socket mounted, cyberlab labs and the Snort and Suricata containers cannot start: the mmt skills then test on external or crafted traces and end at most PARTIAL, and the Snort and Suricata skills do not work. Mounting the socket lifts that limit and gives the container root on the host." />
          </p>
        </DocSection>

        <Part id="python-api" n={3} title="Through the Python API" intro="The command line is a thin layer over a Python API. Use it to start a skill from your own code, follow each step as it happens, answer the skill's questions in your own way, or add the rule agent as one node of a larger LangGraph workflow." />

        <DocSection level={3} id="api-run" title="RuleAgent">
          <p><Rich text="Install `secrulegen` as in [Install](#cli-install), then:" /></p>
          <CodeBlock code={API_RUN} title="python" label="Run a skill with RuleAgent" />
          <p><Rich text="`run()` returns a `RunResult`: `status`, `rules`, `report_path`, `evidence`, `checks`, `checked_status` and `exit_code`. `result.to_dict()` is exactly what `secrulegen run --json` prints. `arun()` is the awaitable form." /></p>
          <p><Rich text="`stream()` yields a `StepEvent` for each skill step, shell command, test result and question; the last one is `run_finished`:" /></p>
          <CodeBlock code={API_STREAM} title="python" label="Stream step events" />
          <p><Rich text="Answer questions and approvals with a callback. A push, pull-request or issue command runs only when the callback answers `yes`. Without a callback, an interactive run returns `WAITING`, and `resume(answer)` continues it, from the same process or a later one." /></p>
          <CodeBlock code={API_QUESTION} title="python" label="Answer questions with a callback" />
        </DocSection>

        <DocSection level={3} id="langgraph" title="In a LangGraph workflow">
          <p><Rich text={'`build_graph()` returns the compiled graph (`CompiledStateGraph`), whose state is `{"messages": [...]}`. Add it as a node of your own graph:'} /></p>
          <CodeBlock code={API_GRAPH} title="python" label="Use the graph as a LangGraph node" />
          <p><Rich text="It takes the same options as `RuleAgent`. As a node it uses the parent graph's checkpointer. `RuleAgent` adds what the bare graph does not have: the prompt that starts a skill by name, the result parser and the events. Extra LangChain tools for the agent go in `tools`, more skill folders in `extra_skills`." /></p>
        </DocSection>

        <DocSection level={3} id="other-workflows" title="From any other workflow">
          <p>
            <Rich text="An agent or orchestrator that is not written in Python can run `secrulegen run <skill> <input> --unattended --json` as a tool, read the result JSON from stdout and branch on the exit code. Unattended runs never push, open a pull request or file an issue, so the calling workflow decides what to do with the rule." />
          </p>
          <p>
            <Rich text={"The full reference — every `RuleAgent` option, result field, event type, environment variable and the `eval` command that compares models — is [docs/api.md](" + API_REF + ") in the repository."} />
          </p>
        </DocSection>

        <DocSection id="uninstall" title="Uninstall">
          <p><Rich text="**Skills:** delete the installed skill folders — under `~/.agents/skills/` or the project's `.claude/skills/`. A skill is only a folder; nothing else is written on your machine." /></p>
          <p><Rich text="**secrulegen:** `uv tool uninstall secrulegen` (or `pipx uninstall secrulegen`), `docker rmi secrulegen:dev` for the image, and delete the work dirs, by default under `~/.cache/secrulegen/`." /></p>
        </DocSection>
      </DocPage>
    </Layout>
  );
}
