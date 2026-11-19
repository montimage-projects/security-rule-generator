import data from "@/generated/catalog.json";

export type Engine = "mmt-security" | "suricata" | "snort";
export type Role = "generated" | "converted" | "source";
export type Status = "COMPLETE" | "PARTIAL" | "BLOCKED" | "UNKNOWN";

export interface Trace { name: string; path: string; role: "attack" | "benign" | "evidence"; local: string; sidecars: { name: string; local: string }[] }
export interface Check { check: string; observed: string; status: string }
export interface Rule {
  slug: string;
  file: string;
  engine: Engine;
  role: Role;
  ruleId: string;
  title: string;
  kind: string;
  attributes: string[];
  protocols: string[];
  cves: string[];
  plugin: { name: string; path: string; url: string } | null;
  skill: string | null;
  run: { folder: string; sub: string | null; date: string; title: string; note: string; url: string };
  status: Status;
  report: { title: string; summary: string; checks: Check[]; limits: string[]; sources: { label: string; url: string }[]; url: string; local: string } | null;
  licence: { name: string; url: string };
  traces: Trace[];
  text: string;
  bytes: number;
  download: string;
  repoPath: string;
  githubUrl: string;
  twin?: string | null;
}

export const RULES = (data.rules as Rule[]).slice().sort((a, b) => b.run.date.localeCompare(a.run.date) || a.slug.localeCompare(b.slug));

export const ENGINE_LABEL: Record<Engine, string> = { "mmt-security": "mmt-security", suricata: "Suricata 7", snort: "Snort 3" };
export const ROLE_LABEL: Record<Role, string> = { generated: "Generated", converted: "Converted to mmt-security", source: "Source rule (third-party)" };
/**
 * Absolute URL of a file this site serves. Files are served by the site itself, not GitHub,
 * so downloads and agent prompts work while the repo is private. Client-only (needs location).
 */
export const siteUrl = (local: string) => (typeof window === "undefined" ? local : new URL(local, window.location.href).href);

export const idLabel = (r: Rule) => (r.engine === "mmt-security" ? "property_id" : "sid");

export function searchText(r: Rule) {
  return [r.title, r.ruleId, r.file, r.engine, r.kind, r.skill, r.run.title, r.run.note, ...r.protocols, ...r.attributes, ...r.cves, r.report?.summary].join(" ").toLowerCase();
}

/** Short name used by the mmt-security check/ suite: the file name without extension. */
const baseName = (r: Rule) => r.file.replace(/\.(xml|rules)$/, "");

function pickTraces(r: Rule) {
  const attack = r.traces.find((t) => t.role === "attack") ?? r.traces.find((t) => t.role === "evidence");
  const benign = r.traces.find((t) => t.role === "benign");
  return { attack, benign };
}

export interface UsageStep { title: string; body?: string; code?: string }

/**
 * Steps to install and test a rule. Commands and flags come from the skills' own
 * script usage lines (skills/*\/scripts/*.sh headers) and examples/README.md.
 */
export function usageSteps(r: Rule): UsageStep[] {
  const { attack, benign } = pickTraces(r);
  const a = attack?.name ?? "attack.pcap";
  const b = benign?.name ?? "benign.pcap";
  const picked = [attack, benign].filter(Boolean) as Trace[];
  const traceCmd = picked.flatMap((t) => [t, ...t.sidecars]).filter((f, i, all) => all.findIndex((o) => o.name === f.name) === i).map((f) => `curl -fsSLo ${f.name} ${siteUrl(f.local)}`).join("\n");

  if (r.engine === "mmt-security") {
    const steps: UsageStep[] = [
      { title: "Download the rule into your mmt-security checkout's rules/ folder.", code: `cd <mmt-security>\ncurl -fsSLo rules/${r.file} ${siteUrl(r.download)}` },
      {
        title: `Check that ${idLabel(r)} ${r.ruleId} is free in your checkout.`,
        body: "Example runs use work-clone ids, so this id may already be taken. If the check fails, set property_id in the file to the id that next_rule_id.sh prints.",
        code: `$SKILLS/mmt-rule-generator/scripts/next_rule_id.sh --check ${r.ruleId}`,
      },
    ];
    if (r.plugin) {
      steps.push({ title: `Install the run's ${r.plugin.name} MMT-DPI plugin first.`, body: `The rule reads ${r.attributes.filter((x) => x.toLowerCase().startsWith(r.plugin!.name)).join(", ")}, which only the plugin in ${r.plugin.path}/ provides.` });
    }
    steps.push(
      { title: "Download the traces this run tested it on.", code: traceCmd || undefined, body: traceCmd ? undefined : "This run registered no trace next to the rule; use your own attack and benign pcaps." },
      {
        title: "Compile and replay it inside a Linux container with MMT-DPI and mmt-security built.",
        body: "MMT does not run on macOS. test_rule.sh compiles with -Werror, then expects at least 1 alert on each --attack pcap and 0 on each --benign pcap.",
        code: `$SKILLS/mmt-rule-generator/scripts/test_rule.sh --rule rules/${r.file} --id ${r.ruleId} \\\n  --attack ${a} --benign ${b}`,
      },
      { title: "Register it in the check/ regression suite.", code: `$SKILLS/mmt-rule-generator/scripts/add_check.sh --id ${r.ruleId} --pcap ${a} --name ${baseName(r)}` },
    );
    return steps;
  }

  const gen = r.engine === "snort" ? "snort-rule-generator" : "suricata-rule-generator";
  const tool = r.engine === "snort" ? "snort.sh" : "suricata.sh";
  const steps: UsageStep[] = [
    { title: "Download the rule into your rules repo's rules/ folder.", code: `cd <rules-repo>\ncurl -fsSLo rules/${r.file} ${siteUrl(r.download)}` },
    { title: `Lint it in the pinned ${ENGINE_LABEL[r.engine]} container.`, code: `$SKILLS/${gen}/scripts/${tool} lint --rules rules/${r.file}` },
    {
      title: "Download the traces this run tested it on, with their provenance files.",
      body: picked.some((t) => t.sidecars.length)
        ? "test_rule.sh checks each pcap against its .provenance.json sidecar and cyberlab's verify.json, so keep them next to the pcap."
        : "These traces have no cyberlab provenance files, so test_rule.sh will fail its provenance check; use traces from your own cyberlab lab instead.",
      code: traceCmd || undefined,
    },
    {
      title: "Replay it on the attack and benign traces.",
      body: "Passes when the attack trace raises at least 1 alert for this sid and the benign trace raises none.",
      code: `$SKILLS/${gen}/scripts/test_rule.sh --rule rules/${r.file} --sid ${r.ruleId} \\\n  --attack ${a} --benign ${b}`,
    },
  ];
  if (r.role === "source") {
    const conv = r.engine === "snort" ? "snort-to-mmt-rule" : "suricata-to-mmt-rule";
    steps.push({ title: "Convert it to mmt-security yourself, or use the converted rule from this run.", code: `/${conv} rules/${r.file} sid ${r.ruleId}` });
  }
  return steps;
}

/** A prompt the user pastes into their agent. It installs and tests the rule and stops before any commit. */
export function agentPrompt(r: Rule): string {
  const { attack, benign } = pickTraces(r);
  const listed = new Set<string>();
  const traces = ([attack, benign].filter(Boolean) as Trace[]).flatMap((t) => [
    `- ${t.role === "benign" ? "Benign" : "Attack"} trace: ${siteUrl(t.local)}`,
    // verify.json is shared by both traces of a lab: list it once.
    ...t.sidecars.filter((sc) => !listed.has(sc.local) && listed.add(sc.local)).map((sc) => `  - keep next to it: ${siteUrl(sc.local)}`),
  ]);
  const header = [
    `Install and test this ${ENGINE_LABEL[r.engine]} rule from the SecRulgen rule catalog.`,
    "",
    `Rule: ${r.title} (${idLabel(r)} ${r.ruleId})`,
    `Rule file: ${siteUrl(r.download)}`,
    r.report ? `Run report: ${siteUrl(r.report.local)}` : "",
    ...traces,
    `Licence: ${r.licence.name}`,
    "",
  ].filter((l, i, arr) => l !== "" || arr[i - 1] !== "");

  if (r.engine === "mmt-security") {
    return [
      ...header,
      "Work in my mmt-security checkout (the current repo). Use the scripts of the mmt-rule-generator skill if it is installed, and run MMT only inside a Linux container, never on macOS.",
      "",
      `1. Download the rule file into rules/${r.file}.`,
      `2. Check that property_id ${r.ruleId} is free with scripts/next_rule_id.sh --check ${r.ruleId}. If it is taken, renumber the rule to the id next_rule_id.sh prints and tell me the new id.`,
      ...(r.plugin ? [`3. The rule needs the ${r.plugin.name} MMT-DPI plugin (${r.plugin.path} in the security-rule-generator repo). Build and install it before compiling the rule.`] : []),
      `${r.plugin ? 4 : 3}. Download the traces above, then run scripts/test_rule.sh --rule rules/${r.file} --id <id> --attack <attack pcap> --benign <benign pcap>. It must compile with -Werror, raise at least 1 alert on the attack trace and 0 on the benign trace.`,
      `${r.plugin ? 5 : 4}. Register it with scripts/add_check.sh and run scripts/regression.sh. Report any new failure.`,
      "",
      "Report each check as PASS or FAIL with the command you ran. Do not commit, push or open a PR unless I reply PR: yes.",
    ].join("\n");
  }
  const gen = r.engine === "snort" ? "snort-rule-generator" : "suricata-rule-generator";
  const tool = r.engine === "snort" ? "snort.sh" : "suricata.sh";
  return [
    ...header,
    `Work in my rules repo (the current repo, with rules/ and tests/). Use the scripts of the ${gen} skill, which run ${ENGINE_LABEL[r.engine]} only in its pinned Docker container.`,
    "",
    `1. Download the rule file into rules/${r.file}. Check that sid ${r.ruleId} is not already used in rules/.`,
    `2. Lint it with scripts/${tool} lint --rules rules/${r.file}.`,
    "3. Download the traces above and the provenance files listed under each one, into the same folder as the trace.",
    `4. Run scripts/test_rule.sh --rule rules/${r.file} --sid ${r.ruleId} --attack <attack pcap> --benign <benign pcap>. It must raise at least 1 alert on the attack trace and 0 on the benign trace.`,
    "5. If it passes, register it with scripts/register_test.sh and run scripts/regression.sh. Report any new failure.",
    "",
    "Report each check as PASS or FAIL with the command you ran. Do not commit, push or open a PR unless I reply PR: yes.",
  ].join("\n");
}
