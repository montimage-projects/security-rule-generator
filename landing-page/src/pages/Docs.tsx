import { Layout } from "@/components/Layout";
import { CodeBlock } from "@/components/CodeBlock";
import { DocPage, DocSection, Toc } from "@/components/Prose";
import { Gap, Rich } from "@/components/Rich";
import { tree } from "@/lib/site";

// Every command below is copied verbatim from README.md → Install, or from the
// Usage block of skills/<name>/docs/README.md.
const NPX = `# Pick skills and agents interactively (installs into the current project)
npx skills add luongnv89/security-rule-generator

# List the skills in the repo without installing
npx skills add luongnv89/security-rule-generator --list

# One skill, for Claude Code, available in every project (-g)
npx skills add luongnv89/security-rule-generator --skill mmt-rule-generator -a claude-code -g

# All five skills, for Claude Code, available in every project
npx skills add luongnv89/security-rule-generator --skill '*' -a claude-code -g -y`;

const ASM = `# All five skills, for Claude Code, available in every project
asm install github:luongnv89/security-rule-generator --all -p claude -s global -y

# One skill
asm install github:luongnv89/security-rule-generator --path skills/mmt-rule-generator -p claude -s global`;

const COMMANDS = [
  { name: "mmt-rule-generator", usage: "/mmt-rule-generator <attack description | CVE-id | ATT&CK id | URL>", where: "an mmt-security checkout" },
  { name: "snort-rule-generator", usage: "/snort-rule-generator <attack description | CVE-… | T…>", where: "a rules repo: a git repo with a `.snort-rule-generator` marker or `rules/*.rules`" },
  { name: "suricata-rule-generator", usage: "/suricata-rule-generator <attack description | CVE-… | T…>", where: "a rules repo: a git repo with a `.suricata-rule-generator` marker or `rules/*.rules`" },
  { name: "suricata-to-mmt-rule", usage: "/suricata-to-mmt-rule <Suricata rule text | rules file [sid N]>", where: "an mmt-security checkout" },
  { name: "snort-to-mmt-rule", usage: "/snort-to-mmt-rule <Snort rule text | rules file [sid N]>", where: "an mmt-security checkout" },
];

const TOC = [
  { id: "requirements", label: "Requirements" },
  { id: "install", label: "Install" },
  { id: "configure", label: "Configure" },
  { id: "first-run", label: "First run" },
  { id: "commands", label: "Commands" },
  { id: "uninstall", label: "Uninstall" },
];

export default function Docs() {
  return (
    <Layout page="docs">
      <DocPage title="Getting started" lead="Install the five skills, add cyberlab for lab traffic, and run your first rule." aside={<Toc items={TOC} />}>
        <DocSection id="requirements" title="Requirements">
          <ul className="list-disc space-y-2 pl-5 marker:text-subtle">
            <li><Rich text="Node.js 22.20 or later for `npx skills`, or [asm (agent-skill-manager)](https://github.com/luongnv89/asm)." /></li>
            <li>Docker. MMT, Snort and Suricata only run inside Linux containers that the skills build and pin.</li>
            <li>An agent such as Claude Code.</li>
          </ul>
        </DocSection>

        <DocSection id="install" title="Install">
          <p><Rich text="You can install the skills with either [`npx skills`](https://www.npmjs.com/package/skills) or `asm`. Both find every skill under `skills/`." /></p>
          <h3 className="pt-2 font-display text-lg font-semibold text-ink">With npx</h3>
          <CodeBlock code={NPX} title="npx skills" label="Install the skills with npx skills" />
          <h3 className="pt-2 font-display text-lg font-semibold text-ink">With asm</h3>
          <CodeBlock code={ASM} title="asm" label="Install the skills with asm" />
          <h3 className="pt-2 font-display text-lg font-semibold text-ink">cyberlab, for lab traffic</h3>
          <p><Rich text="cyberlab gives every skill its lab traffic. At run time the skills lease it with `asm deps` when the subcommand exists (asm 2.7.0 does not have it); otherwise they use a local checkout — `CYBERLAB_DIR` first, then a `cyberlab/` directory next to the pinned repository." /></p>
          <CodeBlock code="npx skills add montimage-projects/cyberlab --skill cyberlab" title="npx skills" label="Install cyberlab with npx skills" />
          <CodeBlock code="asm install github:montimage-projects/cyberlab --path skills/cyberlab" title="asm" label="Install cyberlab with asm" />
        </DocSection>

        <DocSection id="configure" title="Configure">
          <ul className="list-disc space-y-2 pl-5 marker:text-subtle">
            <li><Rich text="Use `-s project` to install into the current project's `.claude/skills/` instead, and `-p all` to install for every supported agent." /></li>
            <li>
              <Rich text="**The converters reuse the generators' scripts.** `suricata-to-mmt-rule` needs `mmt-rule-generator`; `snort-to-mmt-rule` needs `mmt-rule-generator` and `snort-rule-generator`. They look for them next to themselves, then in `~/.agents/skills/`, then fetch them for the run with `asm deps acquire` if asm is installed. The simplest setup is to install all five skills together." />
            </li>
          </ul>
        </DocSection>

        <DocSection id="first-run" title="First run">
          <p>
            <Rich text="Start your agent inside the repository the skill works on (an mmt-security checkout for the `mmt` skills, a rules repo with `rules/`, `tests/` and `labs/` for the Snort and Suricata generators) and type `/<skill-name>`, for example:" />
          </p>
          <CodeBlock code="/mmt-rule-generator CVE-2021-44228" title="agent prompt" label="First-run agent prompt" />
          <p><Rich text="Each skill's `docs/README.md` covers its inputs, outputs and options." /></p>
        </DocSection>

        <DocSection id="commands" title="Commands">
          <div className="space-y-5">
            {COMMANDS.map((c) => (
              <div key={c.name}>
                <p className="mb-2 text-sm">
                  <a href={tree(`skills/${c.name}/docs/README.md`).replace("/tree/", "/blob/")} className="font-mono text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal">
                    {c.name}
                  </a>{" "}
                  <span className="text-subtle">— run inside <Rich text={c.where} /></span>
                </p>
                <CodeBlock code={c.usage} title="usage" label={`usage: ${c.name}`} />
              </div>
            ))}
          </div>
        </DocSection>

        <DocSection id="uninstall" title="Uninstall">
          <p><Gap>[proof needed — uninstall command for npx skills and asm]</Gap></p>
        </DocSection>
      </DocPage>
    </Layout>
  );
}
