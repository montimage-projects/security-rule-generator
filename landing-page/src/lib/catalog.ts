import data from "@/generated/catalog.json";

export type Engine = "mmt-security" | "suricata" | "snort";
export type Role = "generated" | "converted" | "source";
export type Status = "COMPLETE" | "PARTIAL" | "BLOCKED" | "UNKNOWN";

export type RefType = "advisory" | "cve" | "cert" | "kev" | "research" | "news" | "mitre" | "rule-doc" | "source";
/** A public reference about the attack a rule detects (data/attack-references.json), or a Source from the run report. */
export interface Reference { title: string; publisher: string | null; type: RefType; date: string | null; url: string; why: string | null }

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
  plugin: { name: string } | null;
  skill: string | null;
  run: { folder: string; sub: string | null; date: string };
  status: Status;
  report: { summary: string; limits: string[] } | null;
  references: Reference[];
  referencesNote: string;
  licence: { name: string; url: string };
  text: string;
  bytes: number;
  download: string;
  twin?: string | null;
}

export const RULES = (data.rules as Rule[]).slice().sort((a, b) => b.run.date.localeCompare(a.run.date) || a.slug.localeCompare(b.slug));

export const ENGINE_LABEL: Record<Engine, string> = { "mmt-security": "mmt-security", suricata: "Suricata 7", snort: "Snort 3" };
export const ROLE_LABEL: Record<Role, string> = { generated: "Generated", converted: "Converted to mmt-security", source: "Source rule (third-party)" };
/**
 * Absolute URL of a file this site serves (rule files and licence notices). Files are served by
 * the site itself, not GitHub, so downloads and agent prompts work while the repo is private.
 * Client-only (needs location): use it only in the detail panel, which is never prerendered.
 */
export const siteUrl = (local: string) => (typeof window === "undefined" ? local : new URL(local, window.location.href).href);

export const REF_LABEL: Record<RefType, string> = {
  advisory: "Advisory",
  cve: "CVE",
  cert: "CERT",
  kev: "CISA KEV",
  research: "Research",
  news: "News",
  mitre: "MITRE ATT&CK",
  "rule-doc": "Rule doc",
  source: "Source",
};
export const isKev = (r: Rule) => r.references.some((x) => x.type === "kev");

export const idLabel = (r: Rule) => (r.engine === "mmt-security" ? "property_id" : "sid");

export function searchText(r: Rule) {
  return [r.title, r.ruleId, r.file, r.engine, r.kind, r.skill, ...r.protocols, ...r.attributes, ...r.cves, r.report?.summary, ...r.references.flatMap((x) => [x.title, x.publisher])].join(" ").toLowerCase();
}


export const CONTACT_EMAIL = "contact@montimage.eu";

/** What the run kept besides the rule, which the catalog sends by email instead of publishing. */
const requestable = (r?: Rule) => [
  "Test traces (pcaps)",
  "Full run report with all checks",
  "Run logs",
  "Provenance files of the traces",
  ...(r?.plugin ? [`Source of the ${r.plugin.name} MMT-DPI plugin the rule needs`] : []),
];

/**
 * mailto: link that asks Montimage for a rule's experiment details. Built from rule data only
 * (no window), so the prerendered HTML and the client render match. RFC 6068: CRLF line breaks.
 */
export function requestDetailsHref(r?: Rule): string {
  const subject = r ? `SecRulgen: details for rule ${r.ruleId} ${r.title}` : "SecRulgen: details for rule catalog runs";
  const about = r
    ? [`Rule: ${r.title}`, `ID: ${idLabel(r)} ${r.ruleId}`, `Engine: ${ENGINE_LABEL[r.engine]}`, `Run folder: ${r.run.folder}${r.run.sub ? `/${r.run.sub}` : ""}`]
    : ["Rule(s) (title or id): "];
  const body = [
    "Hello Montimage team,",
    "",
    `I would like the experiment details for ${r ? "this rule" : "these rules"} from the SecRulgen rule catalog.`,
    "",
    ...about,
    "",
    "Please send (delete what I do not need):",
    ...requestable(r).map((x) => `- [ ] ${x}`),
    "",
    "Name: ",
    "Organisation: ",
    "Intended use: ",
    "",
    "Thank you.",
  ].join("\r\n");
  return `mailto:${CONTACT_EMAIL}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
}

export const STATUS_NOTE: Record<Status, string> = {
  COMPLETE: "COMPLETE: every check of the example run passed.",
  PARTIAL: "PARTIAL: the run delivered this rule, but at least one check could not be proven. See the known limits.",
  BLOCKED: "BLOCKED: the run stopped before it could prove this rule.",
  UNKNOWN: "The run did not state a status for this rule.",
};

export interface UsageStep { title: string; body?: string; code?: string }

const OWN_PCAPS =
  "Bring your own captures: an attack pcap that contains the traffic the rule targets, and a benign pcap of normal traffic on the same protocol. The catalog does not ship test traces.";

/**
 * Steps to install, test and deploy a rule on the user's own pcaps. Commands and flags come
 * from the skills' own script usage lines (skills/*\/scripts/*.sh headers).
 */
export function usageSteps(r: Rule): UsageStep[] {
  if (r.engine === "mmt-security") {
    // The id check reads rules/*.xml, so it runs before the download or it finds the rule itself.
    // $ID and $RULE carry a renumbered id and file name into every later command: add_check.sh
    // finds the XML by its id prefix (rules/<id>.*.xml), so a renumbered rule must also be renamed.
    const rest = r.file.replace(/^\d+\./, "");
    const steps: UsageStep[] = [
      {
        title: `Check that ${idLabel(r)} ${r.ruleId} is free in your mmt-security checkout, before you download the rule.`,
        body: "The catalog's rules use work-clone ids, so this id may already be taken. The commands below use $ID and $RULE, so run them in the same shell. MMT_SEC_REPO points the skill's scripts at this checkout.",
        code: `cd <mmt-security>\nexport MMT_SEC_REPO="$PWD"\nID=${r.ruleId}\n"$SKILLS"/mmt-rule-generator/scripts/next_rule_id.sh --check $ID`,
      },
      { title: "Download the rule into the checkout's rules/ folder.", code: `RULE=rules/${r.file}\ncurl -fsSLo "$RULE" ${siteUrl(r.download)}` },
      {
        title: "Only if the id was taken: renumber and rename the rule.",
        body: "Without arguments next_rule_id.sh prints the next free id (the highest id in rules/*.xml plus 1). The file name must start with the new id.",
        code: `NEW=$("$SKILLS"/mmt-rule-generator/scripts/next_rule_id.sh)\nsed -i.bak "s/property_id=\\"$ID\\"/property_id=\\"$NEW\\"/" "$RULE" && rm "$RULE.bak"\nmv "$RULE" "rules/$NEW.${rest}"\nID=$NEW; RULE="rules/$NEW.${rest}"`,
      },
    ];
    if (r.plugin) {
      steps.push({
        title: `Install the ${r.plugin.name} MMT-DPI plugin first.`,
        body: `The rule reads ${r.attributes.filter((x) => x.toLowerCase().startsWith(r.plugin!.name)).join(", ")}, which stock MMT-DPI does not provide. The plugin is not on this site: use Request details to ask for it.`,
      });
    }
    steps.push(
      {
        title: "Compile it and replay it on your traffic, inside a Linux container with MMT-DPI and mmt-security built.",
        body: `${OWN_PCAPS} MMT does not run on macOS. test_rule.sh compiles with -Werror, then expects at least 1 alert on each --attack pcap and 0 on each --benign pcap.`,
        code: `$SKILLS/mmt-rule-generator/scripts/test_rule.sh --rule "$RULE" --id "$ID" \\\n  --attack <attack.pcap> --benign <benign.pcap>`,
      },
      { title: "Register it in the check/ regression suite.", code: `$SKILLS/mmt-rule-generator/scripts/add_check.sh --id "$ID" --pcap <attack.pcap> --name "$(basename "$RULE" .xml)"` },
      {
        title: "Deploy it: compile it to a .so and load it in mmt-probe.",
        body: "MMT-Security loads compiled rules from /opt/mmt/security/rules. Set enable = true in the security block of mmt-probe.conf, then restart mmt-probe.",
        code: `./compile_rule "\${RULE%.xml}.so" "$RULE"\nsudo cp "\${RULE%.xml}.so" /opt/mmt/security/rules/`,
      },
    );
    return steps;
  }

  const gen = r.engine === "snort" ? "snort-rule-generator" : "suricata-rule-generator";
  const tool = r.engine === "snort" ? "snort.sh" : "suricata.sh";
  const alerts = r.engine === "snort" ? "out/alert_json.txt" : "out/eve.json";
  const steps: UsageStep[] = [
    // The sid check reads rules/*.rules, so it runs before the download or it finds the rule itself.
    {
      title: `Check that sid ${r.ruleId} is free in your rules repo, before you download the rule.`,
      body: r.role === "source" ? "This is a published ruleset sid (below 1000000), so the check also prints a NOTE; keep the sid unless it is taken." : undefined,
      code: `cd <rules-repo>\n$SKILLS/${gen}/scripts/${tool} next-sid --check ${r.ruleId}`,
    },
    { title: "Download the rule into the repo's rules/ folder.", code: `curl -fsSLo rules/${r.file} ${siteUrl(r.download)}` },
    { title: `Lint it in the pinned ${ENGINE_LABEL[r.engine]} container.`, code: `$SKILLS/${gen}/scripts/${tool} lint --rules rules/${r.file}` },
    {
      title: "Replay it on your traffic and count its alerts.",
      body: `${OWN_PCAPS} Run it once per pcap: expect at least 1 alert for sid ${r.ruleId} on the attack pcap and 0 on the benign pcap.`,
      code: `$SKILLS/${gen}/scripts/${tool} replay --rules rules/${r.file} --pcap <your-traffic.pcap> --out out/\n$SKILLS/${gen}/scripts/${tool} count --alerts ${alerts} --sid ${r.ruleId}`,
    },
    {
      title: "For a graded test, use traces captured with the cyberlab skill.",
      body: "test_rule.sh also checks provenance: each pcap needs the <name>.provenance.json and verify.json that cyberlab writes next to it, so a pcap from elsewhere fails that check. Use the replay above for those.",
      code: `$SKILLS/${gen}/scripts/test_rule.sh --rule rules/${r.file} --sid ${r.ruleId} \\\n  --attack <attack.pcap> --benign <benign.pcap>`,
    },
    r.engine === "snort"
      ? { title: "Deploy it: load the file in Snort 3.", body: "Pass it with -R, or include it from the ips table of your snort.lua, then restart Snort.", code: `snort -c snort.lua -R rules/${r.file} -i <interface>` }
      : {
          title: "Deploy it: list the file under rule-files in suricata.yaml.",
          body: "Copy it into the sensor's default-rule-path, add it to rule-files, then reload the rules or restart Suricata.",
          code: `# suricata.yaml\nrule-files:\n  - ${r.file}`,
        },
  ];
  if (r.role === "source") {
    const conv = r.engine === "snort" ? "snort-to-mmt-rule" : "suricata-to-mmt-rule";
    steps.push({ title: "Convert it to mmt-security yourself, or use the converted rule from this run.", code: `/${conv} rules/${r.file} sid ${r.ruleId}` });
  }
  return steps;
}

/**
 * A prompt the user pastes into their agent. It downloads only the rule file, lints, installs and
 * tests it on pcaps the user provides, and stops before any commit. Its only URLs are files this
 * site serves (the rule and its licence).
 */
export function agentPrompt(r: Rule): string {
  const header = [
    `Install and test this ${ENGINE_LABEL[r.engine]} rule from the SecRulgen rule catalog.`,
    "",
    `Rule: ${r.title} (${idLabel(r)} ${r.ruleId})`,
    `Rule file: ${siteUrl(r.download)}`,
    `Licence: ${r.licence.name} (${siteUrl(r.licence.url)})`,
    "",
    "Test traffic: I provide an attack pcap and a benign pcap. If I have not given you their paths, ask me for them before testing. Download nothing but the rule file.",
    "",
  ];
  const end = ["", "Report each check as PASS or FAIL with the command you ran. Do not commit, push or open a PR unless I reply `PR: yes`."];

  if (r.engine === "mmt-security") {
    const steps = [
      `Before downloading, check that property_id ${r.ruleId} is free with scripts/next_rule_id.sh --check ${r.ruleId}.`,
      `Download the rule file into rules/${r.file}. If the id was taken, renumber it: set property_id to the id next_rule_id.sh prints, rename the file to rules/<new id>.${r.file.replace(/^\d+\./, "")} (add_check.sh finds a rule by its id prefix), and tell me the new id. Below, <id> and <rule file> mean ${r.ruleId} and rules/${r.file}, or the new id and file if you renumbered.`,
      ...(r.plugin ? [`The rule needs the ${r.plugin.name} MMT-DPI plugin, which is not on the catalog site. If it is not installed, stop and tell me; I can request it from ${CONTACT_EMAIL}.`] : []),
      `Lint it: run scripts/test_rule.sh --rule <rule file> --id <id> with no pcap. It must compile with -Werror and rule_info must list the id.`,
      `Test it: run scripts/test_rule.sh --rule <rule file> --id <id> --attack <my attack pcap> --benign <my benign pcap>. It must raise at least 1 alert on the attack pcap and 0 on the benign pcap.`,
      `Install it: register it with scripts/add_check.sh --id <id> --pcap <my attack pcap> --name <rule file name without .xml>, then run scripts/regression.sh. Report any new failure.`,
    ];
    return [
      ...header,
      "Work in my mmt-security checkout (the current repo). Use the scripts of the mmt-rule-generator skill if it is installed, and run MMT only inside a Linux container, never on macOS.",
      "",
      ...steps.map((s, i) => `${i + 1}. ${s}`),
      ...end,
    ].join("\n");
  }
  const gen = r.engine === "snort" ? "snort-rule-generator" : "suricata-rule-generator";
  const tool = r.engine === "snort" ? "snort.sh" : "suricata.sh";
  const alerts = r.engine === "snort" ? "alert_json.txt" : "eve.json";
  return [
    ...header,
    `Work in my rules repo (the current repo, with rules/ and tests/). Use the scripts of the ${gen} skill, which run ${ENGINE_LABEL[r.engine]} only in its pinned Docker container.`,
    "",
    `1. Before downloading, check that sid ${r.ruleId} is free with scripts/${tool} next-sid --check ${r.ruleId}. If it is taken, stop and tell me. Then download the rule file into rules/${r.file}.`,
    `2. Lint it with scripts/${tool} lint --rules rules/${r.file}.`,
    `3. Test it: for each of my pcaps, run scripts/${tool} replay --rules rules/${r.file} --pcap <pcap> --out <dir>, then scripts/${tool} count --alerts <dir>/${alerts} --sid ${r.ruleId}. It must raise at least 1 alert on the attack pcap and 0 on the benign pcap.`,
    `4. If my pcaps come from a cyberlab lab (each with its .provenance.json and the lab's verify.json), also run scripts/test_rule.sh --rule rules/${r.file} --sid ${r.ruleId} --attack <attack pcap> --benign <benign pcap>, and if it passes register them with scripts/register_test.sh. Otherwise skip this step and report provenance as UNTESTED.`,
    "5. Run scripts/regression.sh and report any new failure.",
    ...end,
  ].join("\n");
}
