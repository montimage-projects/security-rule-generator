import data from "@/generated/catalog.json";
import { CONTACT_EMAIL, EXAMPLES_URL, mailtoHref, REPO_URL } from "@/lib/site";

export { CONTACT_EMAIL };

export type Engine = "mmt-security" | "suricata" | "snort";
export type MadeRole = "generated" | "converted" | "source";
export type Role = MadeRole | "reviewed";
/** What a generator or converter run can report for a rule it wrote. */
export type RunStatus = "COMPLETE" | "PARTIAL" | "BLOCKED" | "UNKNOWN";
/** What a review run can report: it may also leave the rule unchanged. */
export type ReviewStatus = "COMPLETE" | "PARTIAL" | "WONT_FIX";
export type Status = RunStatus | ReviewStatus;
/** Where the rule a review run looked at comes from (feedback.json, rule.origin). */
export type Origin = "upstream" | "fork" | "generated";
/** The complaint a review run answers (feedback.json, report.type). */
export type ReportType = "false_positive" | "false_negative";

export type RefType = "advisory" | "cve" | "cert" | "kev" | "research" | "news" | "mitre" | "rule-doc" | "source";
/** A public reference about the attack a rule detects (data/attack-references.json), or a Source from the run report. */
export interface Reference { title: string; publisher: string | null; type: RefType; date: string | null; url: string; why: string | null }

/** Known limits grouped by type (scripts/build-catalog.mjs, groupLimits). `lead` is the item's own short term. */
export interface LimitGroup { label: string; items: { lead?: string; text: string; notTested?: boolean }[] }

/** A block of mechanism.md text: a paragraph, a list, a table, a Mermaid diagram or code (scripts/build-catalog.mjs, mdBlocks). */
export type MechanismBlock = { type: "p"; text: string } | { type: "list"; items: string[] } | { type: "table"; rows: string[][] } | { type: "mermaid"; code: string } | { type: "code"; code: string };
/** How the attack happens, from the cyberlab lab that made the rule's test traffic: its mechanism.md, and the Standards: and Method: lines of its mission.md. */
export interface Mechanism {
  title: string;
  lab: { name: string; url: string };
  standards: string | null;
  method: string | null;
  intro: MechanismBlock[];
  sections: { heading: string | null; blocks: MechanismBlock[] }[];
  references: { label: string; url: string | null; note: string | null }[];
  traceDocs: { label: string; url: string }[];
}

interface RuleBase {
  slug: string;
  file: string;
  engine: Engine;
  ruleId: string;
  title: string;
  kind: string;
  attributes: string[];
  protocols: string[];
  cves: string[];
  plugin: { name: string } | null;
  skill: string | null;
  run: { folder: string; sub: string | null; date: string; url: string };
  report: { summary: string; limitGroups: LimitGroup[] } | null;
  references: Reference[];
  referencesNote: string;
  /** Null when no cyberlab lab with a mechanism.md made the rule's test traffic (dataset replays, crafted traces, early runs). */
  mechanism: Mechanism | null;
  /** Attack-type tags (display labels) and their search-only aliases, from data/attack-references.json. */
  tags: string[];
  tagAliases: string[];
  licence: { name: string; url: string };
  text: string;
  bytes: number;
  download: string;
  twin?: string | null;
}

/** A rule a generator or converter run wrote: it has no review origin and cannot be WONT_FIX. */
export interface MadeRule extends RuleBase {
  role: MadeRole;
  status: RunStatus;
  /** Only a reviewed rule carries an origin. */
  origin?: never;
  /** Only a reviewed rule carries the complaint it answers. */
  reportType?: never;
}

/** A rule an mmt-rule-review run audited: origin, report type and a review status are all required. */
export interface ReviewedRule extends RuleBase {
  role: "reviewed";
  status: ReviewStatus;
  origin: Origin;
  reportType: ReportType;
}

export type Rule = MadeRule | ReviewedRule;

// catalog.json stores each lab's mechanism once, under "mechanisms"; a rule holds its key (the lab's path).
type Stored<R> = R extends Rule ? Omit<R, "mechanism"> & { mechanism: string | null } : never;
const MECHANISMS = (data as unknown as { mechanisms: Record<string, Mechanism> }).mechanisms;
export const RULES = (data.rules as Stored<Rule>[])
  .map((r) => ({ ...r, mechanism: r.mechanism ? MECHANISMS[r.mechanism] : null }) as Rule)
  .sort((a, b) => b.run.date.localeCompare(a.run.date) || a.slug.localeCompare(b.slug));

export const ENGINE_LABEL: Record<Engine, string> = { "mmt-security": "mmt-security", suricata: "Suricata 7", snort: "Snort 3" };
export const ROLE_LABEL: Record<Role, string> = { generated: "Generated", converted: "Converted to mmt-security", source: "Source rule (third-party)", reviewed: "Reviewed existing rule" };
/** Short role names, for the cards and the Origin filter. */
export const ROLE_SHORT: Record<Role, string> = { generated: "Generated", converted: "Converted", source: "Third-party source", reviewed: "Reviewed" };
const ORIGIN_LABEL: Record<Origin, string> = { upstream: "Montimage's upstream mmt-security rule", fork: "the mmt-security fork's rule", generated: "this catalog's generated rule" };
const ORIGIN_SHORT: Record<Origin, string> = { upstream: "an upstream rule", fork: "a fork rule", generated: "a generated rule" };
/** The role badge of a card: nothing for a generated rule; a reviewed rule says what it is a review of. */
export function roleBadge(r: Rule): string | null {
  if (r.role === "generated") return null;
  if (r.role !== "reviewed") return ROLE_SHORT[r.role];
  const of = ORIGIN_SHORT[r.origin];
  return r.status === "WONT_FIX" ? `Review of ${of}, unchanged` : `Reviewed fix of ${of}`;
}
/** One sentence that says what a reviewed rule is a review of, and whether the review changed it. */
export function reviewNote(r: Rule): string | null {
  if (r.role !== "reviewed") return null;
  const of = `${ORIGIN_LABEL[r.origin]} ${r.ruleId}`;
  return r.status === "WONT_FIX"
    ? `mmt-rule-review reviewed ${of} and left it unchanged: this is the original rule.`
    : `Fixed version of ${of}, written by mmt-rule-review. It keeps the same ${idLabel(r)} and file name, so it replaces the original.`;
}
/**
 * Absolute URL of a file this site serves (rule files and licence notices). Files are served by
 * the site itself, so downloads and agent prompts do not depend on GitHub.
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
/** The badge of one reference: CAPEC pages keep the "mitre" type but are not ATT&CK techniques. */
export function refLabel(ref: Pick<Reference, "type" | "url">): string {
  if (ref.type === "mitre") {
    try {
      if (new URL(ref.url).hostname === "capec.mitre.org") return "MITRE CAPEC";
    } catch {
      /* not an absolute URL: keep the type's label */
    }
  }
  return REF_LABEL[ref.type];
}
export const isKev = (r: Rule) => r.references.some((x) => x.type === "kev");

export const idLabel = (r: Rule) => (r.engine === "mmt-security" ? "property_id" : "sid");

export function searchText(r: Rule) {
  return [r.title, r.ruleId, r.file, r.engine, r.kind, r.skill, ...r.protocols, ...r.attributes, ...r.cves, r.report?.summary, ...r.references.flatMap((x) => [x.title, x.publisher]), ...r.tags, ...r.tagAliases, r.mechanism?.title].join(" ").toLowerCase();
}

/** The catalog's filters. "all" turns one off; the query matches when every word is in searchText(). */
export interface Filters { query: string; engine: string; status: string; role: string; tag: string }
export type FilterKey = "engine" | "status" | "role" | "tag";
// A multi-word query that appears as a phrase in some rule ("command and control") matches that
// phrase only, so its words cannot match apart ("controller … command" in another rule's title).
// Otherwise every word must appear somewhere ("xxe broadworks").
const phraseHit = new Map<string, boolean>();
function isPhraseQuery(q: string): boolean {
  if (!/\s/.test(q)) return false;
  if (!phraseHit.has(q)) phraseHit.set(q, RULES.some((r) => searchText(r).includes(q)));
  return phraseHit.get(q)!;
}

/** True when the rule passes every filter (AND), ignoring `skip` (used for each chip group's live counts). */
export function matchRule(r: Rule, f: Filters, skip?: FilterKey): boolean {
  const q = f.query.trim().toLowerCase().replace(/\s+/g, " ");
  const text = searchText(r);
  return (
    (skip === "engine" || f.engine === "all" || r.engine === f.engine) &&
    (skip === "status" || f.status === "all" || r.status === f.status) &&
    (skip === "role" || f.role === "all" || r.role === f.role) &&
    (skip === "tag" || f.tag === "all" || r.tags.includes(f.tag)) &&
    (isPhraseQuery(q) ? text.includes(q) : q.split(" ").filter(Boolean).every((t) => text.includes(t)))
  );
}

/** mailto: asking Montimage for a rule the catalog lacks. Built from the query only (no window). */
export function ruleRequestHref(query: string): string {
  const q = query.trim();
  const subject = `SecRuleGen: rule request: ${q || "new rule"}`;
  const body = [
    "Hello Montimage team,",
    "",
    `The SecRuleGen rule catalog has no rule for${q ? ` "${q}"` : " the attack I need"}. Could you write one?`,
    "",
    "Attack or CVE: ",
    "Engine (mmt-security, Snort 3 or Suricata 7): ",
    "Sample trace, if I have one (I can send a pcap): ",
    "",
    "Name: ",
    "Organisation: ",
    "",
    "Thank you.",
  ].join("\r\n");
  return mailtoHref(subject, body);
}


/**
 * Link to a rule's run folder in examples/ on GitHub (traces, full report, logs, provenance and,
 * when the rule needs one, the MMT-DPI plugin source). Without a rule: the examples/ folder.
 * Built from rule data only (no window), so the prerendered HTML and the client render match.
 */
export function runDetailsHref(r?: Rule): string {
  return r ? r.run.url : EXAMPLES_URL;
}

export const STATUS_NOTE: Record<Status, string> = {
  COMPLETE: "COMPLETE: every check of the example run passed.",
  PARTIAL: "PARTIAL: the run delivered this rule, but at least one check could not be proven. See the known limits.",
  WONT_FIX: "WONT_FIX: the review found no fix it could prove and left the rule unchanged.",
  BLOCKED: "BLOCKED: the run stopped before it could prove this rule.",
  UNKNOWN: "The run did not state a status for this rule.",
};
/** The status line of the detail panel. A review's PARTIAL is about the fix, not about a new rule. */
export const statusNote = (r: Rule) =>
  r.role === "reviewed" && r.status === "PARTIAL"
    ? "PARTIAL: the review delivered a fixed rule, but on at least one trace it detects less than the original, still raises a false alert, or was not measured. See the known limits."
    : STATUS_NOTE[r.status];

/**
 * One step of the Use it guide. `section` splits the guide into prerequisites and the rule's own
 * steps; `requestTrace` adds the "No suitable trace?" note that links to the run folder on GitHub.
 * `body` is Rich text, so it may hold `code` and [links](https://…).
 */
export interface UsageStep { section: "prereq" | "rule"; title: string; body?: string; code?: string; requestTrace?: boolean }

const OWN_PCAPS =
  "Bring your own captures: an attack pcap that contains the traffic the rule targets, and a benign pcap of normal traffic on the same protocol.";

// Official sources for the prerequisites. Every command below is copied from these, or from the
// skills' own script usage lines (skills/*/scripts/*.sh headers).
export const LINKS = {
  mmtDpi: "https://github.com/Montimage/mmt-dpi#install",
  mmtSecurity: "https://github.com/Montimage/mmt-security",
  mmtProbeInstall: "https://github.com/Montimage/mmt-probe/blob/main/docs/installation.md",
  mmtManual: "https://github.com/Montimage/mmt-manual",
  snortInstall: "https://docs.snort.org/start/installation",
  snortRules: "https://docs.snort.org/start/rules",
  suricataInstall: "https://docs.suricata.io/en/suricata-7.0.17/install.html",
  suricataYaml: "https://docs.suricata.io/en/suricata-7.0.17/configuration/suricata-yaml.html",
  mmtProbeIssue18: "https://github.com/Montimage/mmt-probe/issues/18",
};

/** The skills the commands call, installed from the public repository. */
function skillsStep(skill: string): UsageStep {
  return {
    section: "prereq",
    title: "Get the skill's scripts ($SKILLS).",
    body: `The commands below call the ${skill} skill's scripts. Install the skills from the [public repository](${REPO_URL}) (see [Install](${REPO_URL}#install)) so the skill sits at $SKILLS/${skill} (for example ~/.agents/skills/${skill} or a project's .claude/skills/${skill}).`,
    code: `export SKILLS=<folder the skills were installed into>`,
  };
}

/**
 * Prerequisites, then the steps to install, test and deploy a rule on the user's own pcaps.
 */
export function usageSteps(r: Rule): UsageStep[] {
  if (r.engine === "mmt-security") {
    // The id check reads rules/*.xml, so it runs before the download or it finds the rule itself.
    // $ID and $RULE carry a renumbered id and file name into every later command: add_check.sh
    // finds the XML by its id prefix (rules/<id>.*.xml), so a renumbered rule must also be renamed.
    const rest = r.file.replace(/^\d+\./, "");
    const steps: UsageStep[] = [
      {
        section: "prereq",
        title: "Use Linux, and install in this order: mmt-dpi, mmt-security, mmt-probe.",
        body: `MMT does not support macOS or Windows: use a Linux VM or container there. mmt-dpi's APT packages cover Ubuntu 22.04/24.04/26.04 and Debian 12/13; the [MMT manual](${LINKS.mmtManual}) describes the whole tool.`,
      },
      {
        section: "prereq",
        title: "Install mmt-dpi.",
        body: `On Ubuntu and Debian the [mmt-dpi README](${LINKS.mmtDpi}) prefers its signed APT repository (check the key fingerprint it gives). Next comes the release bootstrap, shown here: it installs the release's .deb or .rpm under /opt/mmt after checking its sha256 and its build attestation, and this block checks the bootstrap itself first (\`curl -fsSL https://github.com/Montimage/mmt-dpi/releases/latest/download/install.sh | sh\` skips that check).`,
        code: "curl -fsSL -o install.sh https://github.com/Montimage/mmt-dpi/releases/latest/download/install.sh\ngh attestation verify install.sh --repo Montimage/mmt-dpi\nsh install.sh",
      },
      {
        section: "prereq",
        title: "Install mmt-security from source.",
        body: `It builds against mmt-dpi in /opt/mmt/dpi and installs to /opt/mmt/security. Keep this checkout: the rule is compiled in it. See the [mmt-security README](${LINKS.mmtSecurity}).`,
        code: "sudo apt-get install build-essential libxml2-dev libpcap-dev libconfuse-dev\ngit clone https://github.com/Montimage/mmt-security.git\ncd mmt-security\nmake\nsudo make install",
      },
      {
        section: "prereq",
        title: "Install mmt-probe with its security module, to run rules on live or captured traffic.",
        body: `Follow the [mmt-probe installation guide](${LINKS.mmtProbeInstall}): it builds the security module with \`make SECURITY_MODULE compile\`. Then set \`enable = true\` in the \`security\` block of mmt-probe.conf. Building against mmt-dpi 1.10 may fail on mmt-probe's main branch: see [issue #18](${LINKS.mmtProbeIssue18}).`,
      },
      {
        section: "prereq",
        title: "Check that the mmt-security checkout compiles rules.",
        body: "compile_rule turns an XML rule into a .so; the skill's scripts find the checkout through MMT_SEC_REPO and mmt-dpi through MMT_DPI_DIR (default /opt/mmt/dpi). This compiles a rule shipped with mmt-security and lists it. If compile_rule is missing, the skill builds the tools with \`make compile_rule standalone rule_info LIBS=\"-ldl -lpthread -lxml2 -l:libmmt_tcpip.so -l:libmmt_core.so\"\`.",
        code: 'cd /path/to/mmt-security\nexport MMT_SEC_REPO="$PWD"\n./compile_rule rules/40.TCP_SYN_scan.so rules/40.TCP_SYN_scan.xml && ./rule_info rules/40.TCP_SYN_scan.so',
      },
      skillsStep("mmt-rule-generator"),
    ];
    // A reviewed rule keeps the id and file name of the rule it reviews, so it replaces that file
    // instead of taking a free id, and the check/ suite already covers its id (no add_check.sh step).
    const reviewed = r.role === "reviewed";
    if (reviewed) {
      steps.push({
        section: "rule",
        title: `Keep a copy of the rule ${r.ruleId} your checkout has, then download this one over it.`,
        body: `This file has the same ${idLabel(r)} and file name as the rule it reviews, so it replaces rules/${r.file}. Two rules with one id must not be loaded together. The commands below use $ID and $RULE, so run them in the same shell.`,
        code: `ID=${r.ruleId}\nRULE=rules/${r.file}\ncp "$RULE" "$RULE.orig"\ncurl -fsSLo "$RULE" ${siteUrl(r.download)}`,
      });
    } else {
      steps.push(
        {
          section: "rule",
          title: `Check that ${idLabel(r)} ${r.ruleId} is free in your mmt-security checkout, before you download the rule.`,
          body: "The catalog's rules use work-clone ids, so this id may already be taken. The commands below use $ID and $RULE, so run them in the same shell.",
          code: `ID=${r.ruleId}\n"$SKILLS"/mmt-rule-generator/scripts/next_rule_id.sh --check $ID`,
        },
        { section: "rule", title: "Download the rule into the checkout's rules/ folder.", code: `RULE=rules/${r.file}\ncurl -fsSLo "$RULE" ${siteUrl(r.download)}` },
        {
          section: "rule",
          title: "Only if the id was taken: renumber and rename the rule.",
          body: "Without arguments next_rule_id.sh prints the next free id (the highest id in rules/*.xml and check/ plus 1). The file name must start with the new id.",
          code: `NEW=$("$SKILLS"/mmt-rule-generator/scripts/next_rule_id.sh)\nsed -i.bak "s/property_id=\\"$ID\\"/property_id=\\"$NEW\\"/" "$RULE" && rm "$RULE.bak"\nmv "$RULE" "rules/$NEW.${rest}"\nID=$NEW; RULE="rules/$NEW.${rest}"`,
        },
      );
    }
    if (r.plugin) {
      steps.push({
        section: "rule",
        title: `Install the ${r.plugin.name} MMT-DPI plugin first.`,
        body: `The rule reads ${r.attributes.filter((x) => x.toLowerCase().startsWith(r.plugin!.name)).join(", ")}, which stock MMT-DPI does not provide. The plugin is not on this site: its source is in the run folder on GitHub (Run files). Once it is installed, regenerate the DPI header in mmt-security, rebuild the tools and recompile your rules.`,
        code: "make gen_dpi\nrm -f src/*.o src/lib/*.o && make",
      });
    }
    steps.push(
      {
        section: "rule",
        title: "Compile it and replay it on your traffic.",
        body: `${OWN_PCAPS}${reviewed ? (r.reportType === "false_positive" ? " Use the traffic that raised the false alerts as the benign pcap." : " Use the attack traffic the original rule missed as the attack pcap.") : ""} test_rule.sh compiles with -Werror, then expects at least 1 alert on each --attack pcap and 0 on each --benign pcap.`,
        code: `"$SKILLS"/mmt-rule-generator/scripts/test_rule.sh --rule "$RULE" --id "$ID" \\\n  --attack /path/to/attack.pcap --benign /path/to/benign.pcap`,
        requestTrace: true,
      },
      reviewed
        ? {
            section: "rule",
            title: "Run the check/ regression suite.",
            body: `regression.sh lists each failing check with the rule ids whose alerts differ. A check that expects the old alerts of rule ${r.ruleId} fails until its expect file is updated; a failure that names another id is a regression.`,
            code: `"$SKILLS"/mmt-rule-generator/scripts/regression.sh`,
          }
        : { section: "rule", title: "Register it in the check/ regression suite.", code: `"$SKILLS"/mmt-rule-generator/scripts/add_check.sh --id "$ID" --pcap /path/to/attack.pcap --name "$(basename "$RULE" .xml)"` },
      {
        section: "rule",
        title: "Deploy it: compile it to a .so and load it in mmt-probe.",
        body: `MMT-Security loads compiled rules from /opt/mmt/security/rules${reviewed ? "; the new .so replaces the old one there" : ""}. With the security block enabled, restart mmt-probe, or run it on a capture from the mmt-probe folder: \`sudo ./probe -t /path/to/your-traffic.pcap\`.`,
        code: `./compile_rule "\${RULE%.xml}.so" "$RULE"\nsudo cp "\${RULE%.xml}.so" /opt/mmt/security/rules/`,
      },
    );
    return steps;
  }

  const snort = r.engine === "snort";
  const gen = snort ? "snort-rule-generator" : "suricata-rule-generator";
  const tool = snort ? "snort.sh" : "suricata.sh";
  const alerts = snort ? "out/alert_json.txt" : "out/eve.json";
  const steps: UsageStep[] = [
    {
      section: "prereq",
      title: snort ? "Install Docker: the skill runs Snort 3.7.3.0 in a pinned container." : "Install Docker: the skill runs Suricata 7.0.17 in a pinned container.",
      body: snort
        ? `The skill's scripts run Snort only in its pinned Docker image, never on the host; \`snort.sh image\` builds or verifies it. To run the rule on a sensor, install Snort 3 from the [official guide](${LINKS.snortInstall}).`
        : `The skill's scripts run Suricata only in the pinned jasonish/suricata:7.0.17 image, never on the host; \`suricata.sh image\` verifies or pulls it. To run the rule on a sensor, install Suricata from the [official guide](${LINKS.suricataInstall}).`,
      code: `"$SKILLS"/${gen}/scripts/${tool} image`,
    },
    skillsStep(gen),
    snort
      ? {
          section: "prereq",
          title: "Prepare the Snort configuration the rule loads into.",
          body: `On a sensor, Snort loads a rules file with -R, or from the ips table of snort.lua ([Snort 3 rules](${LINKS.snortRules})). -T checks the configuration, then exits; the rule itself is linted after the download.`,
          code: "snort -c snort.lua -T",
        }
      : {
          section: "prereq",
          title: "Prepare the suricata.yaml the rule loads into.",
          body: `On a sensor, suricata.yaml lists rule files under rule-files (relative to default-rule-path) and sets HOME_NET and EXTERNAL_NET under vars: address-groups ([suricata.yaml reference](${LINKS.suricataYaml})). The skill's lint and replay bind both to any; pass --var NAME=VALUE to match your sensor. -T checks the configuration, then exits; the rule itself is linted after the download.`,
          code: "suricata -T -v",
        },
    // The sid check reads rules/*.rules, so it runs before the download or it finds the rule itself.
    {
      section: "rule",
      title: `Check that sid ${r.ruleId} is free in your rules repo, before you download the rule.`,
      body: r.role === "source" ? "This is a published ruleset sid (below 1000000), so the check also prints a NOTE; keep the sid unless it is taken." : undefined,
      code: `cd /path/to/rules-repo\n"$SKILLS"/${gen}/scripts/${tool} next-sid --check ${r.ruleId}`,
    },
    { section: "rule", title: "Download the rule into the repo's rules/ folder.", code: `curl -fsSLo rules/${r.file} ${siteUrl(r.download)}` },
    { section: "rule", title: `Lint it in the pinned ${ENGINE_LABEL[r.engine]} container.`, code: `"$SKILLS"/${gen}/scripts/${tool} lint --rules rules/${r.file}` },
    {
      section: "rule",
      title: "Replay it on your traffic and count its alerts.",
      body: `${OWN_PCAPS} Run it once per pcap: expect at least 1 alert for sid ${r.ruleId} on the attack pcap and 0 on the benign pcap.`,
      code: `"$SKILLS"/${gen}/scripts/${tool} replay --rules rules/${r.file} --pcap /path/to/attack.pcap --out out/\n"$SKILLS"/${gen}/scripts/${tool} count --alerts ${alerts} --sid ${r.ruleId}`,
      requestTrace: true,
    },
    snort
      ? {
          section: "rule",
          title: "Deploy it: load the file in Snort 3.",
          body: `Include it from the ips table of your snort.lua (\`ips = { include = 'rules/${r.file}' }\`), or pass it with -R. This runs it on a capture:`,
          code: `snort -c snort.lua -R rules/${r.file} -r /path/to/your-traffic.pcap`,
        }
      : {
          section: "rule",
          title: "Deploy it: list the file under rule-files in suricata.yaml.",
          body: "Copy it into the sensor's default-rule-path, add it to rule-files, then restart Suricata.",
          code: `# suricata.yaml\nrule-files:\n  - ${r.file}`,
        },
  ];
  if (r.role === "source") {
    const conv = snort ? "snort-to-mmt-rule" : "suricata-to-mmt-rule";
    steps.push({ section: "rule", title: "Convert it to mmt-security yourself, or use the converted rule from this run.", code: `/${conv} rules/${r.file} sid ${r.ruleId}` });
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
    `Install and test this ${ENGINE_LABEL[r.engine]} rule from the SecRuleGen rule catalog.`,
    "",
    `Rule: ${r.title} (${idLabel(r)} ${r.ruleId})`,
    `Rule file: ${siteUrl(r.download)}`,
    `Licence: ${r.licence.name} (${siteUrl(r.licence.url)})`,
    "",
    "Test traffic: I provide an attack pcap (/path/to/attack.pcap) and a benign pcap (/path/to/benign.pcap). If I have not given you their paths, ask me for them before testing. Download nothing but the rule file.",
    "",
  ];
  const end = ["", "Report each check as PASS or FAIL with the command you ran. Do not commit, push or open a PR unless I reply `PR: yes`."];

  if (r.engine === "mmt-security") {
    const mmtIntro = "Work in my mmt-security checkout (the current repo). Use the scripts of the mmt-rule-generator skill (public at github.com/montimage-projects/security-rule-generator); if it is not installed under a SKILLS folder I give you, stop and tell me. Run MMT only on Linux (a VM or container on macOS).";
    if (r.role === "reviewed") {
      const steps = [
        `This rule is a reviewed version of the rule with property_id ${r.ruleId} that my checkout already has, with the same file name. Copy rules/${r.file} to rules/${r.file}.orig, then download the rule file over rules/${r.file}. Do not renumber it, and do not keep two rules with this id.`,
        `Lint it: run scripts/test_rule.sh --rule rules/${r.file} --id ${r.ruleId} with no pcap. It must compile with -Werror and rule_info must list the id.`,
        `Test it: run scripts/test_rule.sh --rule rules/${r.file} --id ${r.ruleId} --attack /path/to/attack.pcap --benign /path/to/benign.pcap, with my paths. It must raise at least 1 alert on the attack pcap and 0 on the benign pcap.`,
        `Run scripts/regression.sh. A check that expects the old alerts of rule ${r.ruleId} will fail: list those checks, and report any failure that names another rule id as a regression. Do not rewrite an expect file unless I ask.`,
      ];
      return [...header, mmtIntro, "", ...steps.map((s, i) => `${i + 1}. ${s}`), ...end].join("\n");
    }
    const steps = [
      `Before downloading, check that property_id ${r.ruleId} is free with scripts/next_rule_id.sh --check ${r.ruleId}.`,
      `Download the rule file into rules/${r.file}. If the id was taken, renumber it: set property_id to the id next_rule_id.sh prints, rename the file to rules/<new id>.${r.file.replace(/^\d+\./, "")} (add_check.sh finds a rule by its id prefix), and tell me the new id. Below, <id> and <rule file> mean ${r.ruleId} and rules/${r.file}, or the new id and file if you renumbered.`,
      ...(r.plugin ? [`The rule needs the ${r.plugin.name} MMT-DPI plugin, which is not on the catalog site. If it is not installed, stop and tell me; its source is in the run folder: ${r.run.url}.`] : []),
      `Lint it: run scripts/test_rule.sh --rule <rule file> --id <id> with no pcap. It must compile with -Werror and rule_info must list the id.`,
      `Test it: run scripts/test_rule.sh --rule <rule file> --id <id> --attack /path/to/attack.pcap --benign /path/to/benign.pcap, with my paths. It must raise at least 1 alert on the attack pcap and 0 on the benign pcap.`,
      `Install it: register it with scripts/add_check.sh --id <id> --pcap /path/to/attack.pcap --name <rule file name without .xml>, then run scripts/regression.sh. Report any new failure.`,
    ];
    return [
      ...header,
      mmtIntro,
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
    `Work in my rules repo (the current repo, with rules/ and tests/). Use the scripts of the ${gen} skill, which run ${ENGINE_LABEL[r.engine]} only in its pinned Docker container. The skill is public at github.com/montimage-projects/security-rule-generator; if it is not installed under a SKILLS folder I give you, stop and tell me.`,
    "",
    `1. Before downloading, check that sid ${r.ruleId} is free with scripts/${tool} next-sid --check ${r.ruleId}. If it is taken, stop and tell me. Then download the rule file into rules/${r.file}.`,
    `2. Lint it with scripts/${tool} lint --rules rules/${r.file}.`,
    `3. Test it: for each of my pcaps (/path/to/attack.pcap, /path/to/benign.pcap), run scripts/${tool} replay --rules rules/${r.file} --pcap <pcap> --out <dir>, then scripts/${tool} count --alerts <dir>/${alerts} --sid ${r.ruleId}. It must raise at least 1 alert on the attack pcap and 0 on the benign pcap.`,
    "4. Run scripts/regression.sh and report any new failure.",
    ...end,
  ].join("\n");
}
