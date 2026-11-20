import { Layout } from "@/components/Layout";
import { CodeBlock } from "@/components/CodeBlock";
import { DocPage, DocSection, Toc } from "@/components/Prose";
import { Rich } from "@/components/Rich";
import { skillsRequestHref } from "@/lib/site";

// The skills repository is private: the bundle is sent on request (see Install).
// cyberlab stays public — its commands install it from montimage-projects/cyberlab.
const UNPACK = `# Unpack the bundle where your agent loads skills, so each skill sits at
# $SKILLS/<skill-name> — globally under ~/.agents/skills …
mkdir -p ~/.agents/skills
tar -xzf secrulgen-skills.tar.gz -C ~/.agents/skills
export SKILLS=~/.agents/skills

# … or into the current project only:
# mkdir -p .claude/skills && tar -xzf secrulgen-skills.tar.gz -C .claude/skills`;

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
      <DocPage title="Getting started" lead="Request the five skills, add cyberlab for lab traffic, and run your first rule." aside={<Toc items={TOC} />}>
        <DocSection id="requirements" title="Requirements">
          <ul className="list-disc space-y-2 pl-5 marker:text-subtle">
            <li><Rich text="The skills bundle — it is shared on request, see [Install](#install). No installer is needed: each skill is a folder with a `SKILL.md`, its scripts and its docs." /></li>
            <li>Docker. MMT, Snort and Suricata only run inside Linux containers that the skills build and pin.</li>
            <li><Rich text="An agent such as Claude Code, that loads skills from `~/.agents/skills/` or a project's `.claude/skills/`." /></li>
            <li><Rich text="Optional, for cyberlab: Node.js 22.20 or later for `npx skills`, or [asm (agent-skill-manager)](https://github.com/luongnv89/asm)." /></li>
          </ul>
        </DocSection>

        <DocSection id="install" title="Install">
          <h3 className="pt-2 font-display text-lg font-semibold text-ink">The five skills, on request</h3>
          <p>
            <Rich text={`The skills repository is private, so there is no public install command: [request the skills bundle](${skillsRequestHref()}) and we send you the five skill folders (mmt-rule-generator, snort-rule-generator, suricata-rule-generator, suricata-to-mmt-rule, snort-to-mmt-rule). Then unpack it where your agent loads skills:`} />
          </p>
          <CodeBlock code={UNPACK} title="unpack the bundle" label="Unpack the skills bundle" />
          <h3 className="pt-2 font-display text-lg font-semibold text-ink">cyberlab, for lab traffic (public)</h3>
          <p><Rich text="cyberlab gives every skill its lab traffic, and it is public: install it with either [`npx skills`](https://www.npmjs.com/package/skills) or `asm`. At run time the skills lease it with `asm deps` when the subcommand exists (asm 2.7.0 does not have it); otherwise they use a local checkout — `CYBERLAB_DIR` first, then a `cyberlab/` directory next to the pinned repository." /></p>
          <CodeBlock code="npx skills add montimage-projects/cyberlab --skill cyberlab" title="npx skills" label="Install cyberlab with npx skills" />
          <CodeBlock code="asm install github:montimage-projects/cyberlab --path skills/cyberlab" title="asm" label="Install cyberlab with asm" />
        </DocSection>

        <DocSection id="configure" title="Configure">
          <ul className="list-disc space-y-2 pl-5 marker:text-subtle">
            <li><Rich text="Unpack into `~/.agents/skills/` to make the skills available in every project, or into a project's `.claude/skills/` for that project only." /></li>
            <li>
              <Rich text="**The converters reuse the generators' scripts.** `suricata-to-mmt-rule` needs `mmt-rule-generator`; `snort-to-mmt-rule` needs `mmt-rule-generator` and `snort-rule-generator`. They look for them next to themselves, then in `~/.agents/skills/`. The simplest setup is to unpack all five skills together." />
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
                  <span className="font-mono text-ink">{c.name}</span>{" "}
                  <span className="text-subtle">— run inside <Rich text={c.where} />; <span className="font-mono">{c.name}/docs/README.md</span> in the bundle covers inputs, outputs and options</span>
                </p>
                <CodeBlock code={c.usage} title="usage" label={`usage: ${c.name}`} />
              </div>
            ))}
          </div>
        </DocSection>

        <DocSection id="uninstall" title="Uninstall">
          <p><Rich text="Delete the skill folders you unpacked — under `~/.agents/skills/` or the project's `.claude/skills/`. A skill is only a folder; nothing else is written on your machine." /></p>
        </DocSection>
      </DocPage>
    </Layout>
  );
}
