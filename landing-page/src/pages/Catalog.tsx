import * as React from "react";
import { ArrowRightLeft, ArrowUpRight, Bot, ChevronRight, CircleAlert, CircleCheck, Download, FileCode2, FileText, FolderOpen, Info, Puzzle, Search, SearchCheck, SearchX, Tag, TerminalSquare, Workflow } from "lucide-react";
import { Layout } from "@/components/Layout";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { CodeBlock } from "@/components/CodeBlock";
import { CopyButton } from "@/components/CopyButton";
import { MechanismView } from "@/components/Mechanism";
import { Rich } from "@/components/Rich";
import { agentPrompt, ENGINE_LABEL, idLabel, isKev, matchRule, refLabel, reviewNote, roleBadge, ROLE_LABEL, ROLE_SHORT, RULES, ruleRequestHref, runDetailsHref, statusNote, usageSteps, type Engine, type FilterKey, type RefType, type Role, type Rule } from "@/lib/catalog";
import { cn } from "@/lib/utils";

type Filter<T extends string> = T | "all";

function StatusBadge({ status }: { status: string }) {
  if (status === "COMPLETE")
    return (
      <Badge variant="signal">
        <CircleCheck className="size-3" aria-hidden /> COMPLETE
      </Badge>
    );
  return (
    <Badge variant="warn">
      <CircleAlert className="size-3" aria-hidden /> {status}
    </Badge>
  );
}

function Chips<T extends string>({ label, value, options, onChange }: { label: string; value: Filter<T>; options: { value: Filter<T>; label: string; count: number }[]; onChange: (v: Filter<T>) => void }) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap items-center gap-1.5">
      <span className="mr-1 w-20 shrink-0 text-xs font-medium text-subtle">{label}</span>
      {options.map((o) => {
        const active = value === o.value;
        return (
          <button
            key={o.value}
            type="button"
            aria-pressed={active}
            disabled={o.count === 0 && !active}
            onClick={() => onChange(o.value)}
            className={cn(
              "inline-flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-[13px] transition-colors cursor-pointer disabled:cursor-not-allowed disabled:opacity-35",
              active ? "border-signal text-ink" : "border-line text-muted hover:border-line-strong hover:text-ink",
            )}
          >
            {o.label}
            <span className={cn("font-mono text-[11px]", active ? "text-signal" : "text-subtle")}>{o.count}</span>
          </button>
        );
      })}
    </div>
  );
}

function RuleCard({ rule, onOpen }: { rule: Rule; onOpen: () => void }) {
  const role = roleBadge(rule);
  return (
    <article className="group relative flex flex-col rounded-xl border border-line bg-panel transition-[border-color,transform] duration-200 hover:-translate-y-0.5 hover:border-line-strong">
      {/* The title button's ::after overlay makes the whole card clickable, while the heading and badges stay outside the button. */}
      <div className="flex flex-1 flex-col p-5">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge variant="solid">{ENGINE_LABEL[rule.engine]}</Badge>
          <StatusBadge status={rule.status} />
          {role && <Badge>{role}</Badge>}
          {isKev(rule) && <Badge variant="warn">CISA KEV</Badge>}
        </div>
        <h3 className="mt-4 line-clamp-3 font-display text-[17px] font-semibold leading-snug tracking-[-0.01em] text-ink group-hover:text-white">
          <button
            type="button"
            onClick={onOpen}
            data-rule-slug={rule.slug}
            className="text-left cursor-pointer lg:scroll-mt-60 focus-visible:outline-none after:absolute after:inset-0 after:rounded-xl focus-visible:after:outline-2 focus-visible:after:outline-offset-2 focus-visible:after:outline-solid focus-visible:after:outline-signal"
          >
            {rule.title}
          </button>
        </h3>
        <p className="mt-2 font-mono text-xs text-subtle">
          {idLabel(rule)} {rule.ruleId} · {rule.file}
        </p>
        {/* Attack-type tags: quiet outline chips, not buttons, so the card's ::after click target stays whole. */}
        <ul role="list" aria-label="Attack type" className="mt-3 flex flex-wrap gap-1">
          {rule.tags.slice(0, 3).map((t) => (
            <li key={t} className="inline-flex items-center gap-1 rounded-full border border-line px-2 py-0.5 text-[11px] text-muted">
              <Tag className="size-3 text-subtle" aria-hidden />
              {t}
            </li>
          ))}
          {rule.tags.length > 3 && (
            <li className="inline-flex items-center rounded-full border border-line px-2 py-0.5 text-[11px] text-subtle">
              +{rule.tags.length - 3}
              <span className="sr-only"> more: {rule.tags.slice(3).join(", ")}</span>
            </li>
          )}
        </ul>
        <div className="mt-4 flex flex-wrap gap-1">
          {rule.protocols.map((p) => (
            <span key={p} className="rounded-[4px] bg-white/[0.04] px-1.5 py-0.5 font-mono text-[11px] text-muted">
              {p}
            </span>
          ))}
          {rule.cves.map((c) => (
            <span key={c} className="rounded-[4px] border border-line px-1.5 py-0.5 font-mono text-[11px] text-muted">
              {c}
            </span>
          ))}
        </div>
        <p className="mt-auto pt-5 text-xs text-subtle">
          {rule.run.date} · {rule.skill ?? "skill not named in the run"}
        </p>
      </div>
      <div className="relative z-10 flex items-center gap-2 border-t border-line px-3 py-2.5">
        {/* lg:scroll-mt-60: keep focused controls clear of the sticky filter bar when tabbing. */}
        <Button variant="ghost" size="sm" onClick={onOpen} className="lg:scroll-mt-60">
          <FileText /> Details
        </Button>
        <Button asChild variant="ghost" size="sm" className="lg:scroll-mt-60">
          <a href={rule.download} download={rule.file}>
            <Download /> Download
          </a>
        </Button>
      </div>
    </article>
  );
}

// What the How it happens tab holds, said only as far as the lab's documents give it.
function mechanismSummary(m: NonNullable<Rule["mechanism"]>) {
  const blocks = [...m.intro, ...m.sections.flatMap((s) => s.blocks)];
  const parts = ["who attacks whom and how the attack works"];
  if (blocks.some((b) => b.type === "mermaid")) parts.push("the exchange as sequence diagrams");
  if (m.method) parts.push("the method the lab followed");
  else if (m.standards) parts.push("the standards it maps to");
  return parts.length > 1 ? parts.slice(0, -1).join(", ") + " and " + parts[parts.length - 1] : parts[0];
}

// A limit whose group label was taken off starts mid-sentence ("the rule matches POST only"):
// capitalise a leading lower-case letter for display. Code spans (`track by_dst`) are left as they are.
const sentenceCase = (t: string) => (/^[a-z]/.test(t) ? t[0].toUpperCase() + t.slice(1) : t);

const REF_GROUPS: { label: string; types: RefType[] }[] = [
  { label: "Advisories & alerts", types: ["advisory", "cve", "cert", "kev"] },
  { label: "Research & news", types: ["research", "news"] },
  { label: "Technique & rule docs", types: ["mitre", "rule-doc"] },
  { label: "More sources", types: ["source"] },
];

/** Links to the run folder in examples/ on GitHub: what the catalog does not copy (traces, report, logs, provenance). */
function RunFiles({ rule, className }: { rule?: Rule; className?: string }) {
  return (
    <Button asChild variant="outline" size="sm" className={className}>
      <a href={runDetailsHref(rule)} aria-label={rule ? `Run files for ${rule.title} on GitHub` : "Example run files on GitHub"}>
        <FolderOpen /> Run files
      </a>
    </Button>
  );
}

function Fact({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[8.5rem_1fr] gap-3 py-2.5 text-sm">
      <dt className="text-subtle">{k}</dt>
      <dd className="min-w-0 text-ink [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}

function RuleDetail({ rule, onSelect, onTag }: { rule: Rule; onSelect: (slug: string) => void; onTag: (tag: string) => void }) {
  const twin = rule.twin ? RULES.find((r) => r.slug === rule.twin) : undefined;
  const review = reviewNote(rule);
  const steps = usageSteps(rule);
  const prompt = agentPrompt(rule);
  const lines = rule.text.replace(/\n$/, "").split("\n");
  const [tab, setTab] = React.useState("overview");
  // The Overview link to the mechanism unmounts with its tab: focus moves to the mechanism tab, not <body>.
  const mechanismTabRef = React.useRef<HTMLButtonElement>(null);
  const openMechanism = () => {
    setTab("mechanism");
    requestAnimationFrame(() => mechanismTabRef.current?.focus());
  };

  return (
    // Small or short screens: the whole panel scrolls, so a long title cannot squeeze the tab content.
    <div className="flex h-full flex-col max-sm:overflow-y-auto [@media(max-height:560px)]:overflow-y-auto">
      <div className="border-b border-line px-5 pb-4 pt-5 pr-14 sm:px-8 sm:pb-5 sm:pt-6">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge variant="solid">{ENGINE_LABEL[rule.engine]}</Badge>
          <StatusBadge status={rule.status} />
          <Badge>{ROLE_LABEL[rule.role]}</Badge>
        </div>
        <SheetTitle className="mt-3 font-display text-[clamp(1.15rem,3vw,1.75rem)] font-semibold leading-tight tracking-[-0.02em] text-balance sm:mt-4">{rule.title}</SheetTitle>
        <SheetDescription className="mt-2 font-mono text-xs text-subtle">
          {idLabel(rule)} {rule.ruleId} · {rule.file} · {(rule.bytes / 1024).toFixed(1)} KB
        </SheetDescription>
        <p className="mt-2 text-sm text-muted">{statusNote(rule)}</p>
        {/* Short labels on phones; the row wraps rather than overflow. */}
        <div className="mt-4 flex flex-wrap items-center gap-2 sm:mt-5">
          <Button asChild size="sm">
            <a href={rule.download} download={rule.file}>
              <Download /> Download<span className="hidden sm:inline"> rule file</span>
            </a>
          </Button>
          <CopyButton text={prompt} label="Copy agent prompt" className="max-sm:hidden" />
          <CopyButton text={prompt} label="Copy prompt" className="sm:hidden" />
          <RunFiles rule={rule} />
        </div>
      </div>

      <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-1 flex-col max-sm:flex-none [@media(max-height:560px)]:flex-none">
        <TabsList className="px-3 sm:px-6">
          <TabsTrigger value="overview">
            <Info /> Overview
          </TabsTrigger>
          {rule.mechanism && (
            <TabsTrigger value="mechanism" ref={mechanismTabRef}>
              <Workflow /> <span className="sm:hidden">Attack</span>
              <span className="max-sm:hidden">How it happens</span>
            </TabsTrigger>
          )}
          <TabsTrigger value="rule">
            <FileCode2 /> Rule file
          </TabsTrigger>
          <TabsTrigger value="use">
            <TerminalSquare /> Use it
          </TabsTrigger>
          <TabsTrigger value="prompt">
            <Bot /> Agent prompt
          </TabsTrigger>
        </TabsList>

        <div className="min-h-0 flex-1 overflow-y-auto px-5 pb-10 sm:px-8 max-sm:flex-none max-sm:overflow-visible [@media(max-height:560px)]:flex-none [@media(max-height:560px)]:overflow-visible">
          <TabsContent value="overview" className="space-y-8">
            {rule.report?.summary && (
              <p className="text-[15.5px] leading-relaxed text-ink/90">
                <Rich text={rule.report.summary} />
              </p>
            )}
            {rule.mechanism && (
              <button type="button" onClick={openMechanism} className="flex w-full items-center gap-3 rounded-lg border border-line p-4 text-left text-sm transition-colors hover:border-signal cursor-pointer">
                <Workflow className="size-4 shrink-0 text-signal" aria-hidden />
                <span className="min-w-0 flex-1 text-muted">
                  <span className="block font-medium text-ink">How the attack happens</span>
                  {rule.mechanism.title}: {mechanismSummary(rule.mechanism)}.
                </span>
                <ChevronRight className="size-4 shrink-0 text-subtle" aria-hidden />
              </button>
            )}
            {rule.plugin && (
              <div className="flex gap-3 rounded-lg border border-line-strong p-4 text-sm text-muted">
                <Puzzle className="mt-0.5 size-4 shrink-0 text-signal" aria-hidden />
                <p>
                  Needs the <span className="text-ink">{rule.plugin.name}</span> MMT-DPI plugin from this run. Its source is not on this site: it is in the run files on GitHub.
                </p>
              </div>
            )}
            {review && (
              <div className="flex gap-3 rounded-lg border border-line-strong p-4 text-sm text-muted">
                <SearchCheck className="mt-0.5 size-4 shrink-0 text-signal" aria-hidden />
                <p>{review}</p>
              </div>
            )}
            {twin && (
              <button type="button" onClick={() => onSelect(twin.slug)} className="flex w-full items-center gap-3 rounded-lg border border-line p-4 text-left text-sm transition-colors hover:border-signal cursor-pointer">
                <ArrowRightLeft className="size-4 shrink-0 text-signal" aria-hidden />
                <span className="text-muted">
                  {rule.role === "converted" ? "Converted from" : "Converted to"} <span className="text-ink">{ENGINE_LABEL[twin.engine]} {idLabel(twin)} {twin.ruleId}</span> ({twin.file})
                </span>
              </button>
            )}

            <dl className="divide-y divide-line border-y border-line">
              <Fact k="Attack type">
                <span className="flex flex-wrap gap-1.5">
                  {rule.tags.map((t) => (
                    <button
                      key={t}
                      type="button"
                      onClick={() => onTag(t)}
                      aria-label={`Filter by tag ${t}`}
                      className="inline-flex items-center gap-1 rounded-full border border-line px-2.5 py-0.5 text-[12.5px] text-muted transition-colors hover:border-signal hover:text-ink cursor-pointer"
                    >
                      <Tag className="size-3 text-subtle" aria-hidden />
                      {t}
                    </button>
                  ))}
                </span>
              </Fact>
              <Fact k="Engine">{ENGINE_LABEL[rule.engine]}</Fact>
              <Fact k={rule.engine === "mmt-security" ? "Type" : "Classtype"}>{rule.kind || "—"}</Fact>
              <Fact k="Protocols">{rule.protocols.join(", ") || "—"}</Fact>
              <Fact k={rule.engine === "mmt-security" ? "Attributes" : "Keywords"}>
                <span className="font-mono text-[12.5px] text-muted">{rule.attributes.join(", ") || "—"}</span>
              </Fact>
              {rule.cves.length > 0 && <Fact k="CVE">{rule.cves.join(", ")}</Fact>}
              <Fact k="Skill">{rule.skill ?? "Not named in the run"}</Fact>
              <Fact k="Licence">
                <a className="underline decoration-line-strong underline-offset-4 hover:decoration-signal" href={rule.licence.url}>
                  {rule.licence.name}
                </a>
              </Fact>
            </dl>

            {rule.report && rule.report.limitGroups.length > 0 && (
              <div>
                <h3 className="font-display text-lg font-semibold">Known limits</h3>
                {/* One labelled list per kind of limit, styled like the Evidence & references groups.
                    The lead sits on its own line so items stay readable at 375px. */}
                {rule.report.limitGroups.map((g) => (
                  <div key={g.label} className="mt-6 first-of-type:mt-4">
                    <h4 className="text-xs font-semibold uppercase tracking-[0.08em] text-subtle">{g.label}</h4>
                    <ul role="list" className="mt-3 space-y-4">
                      {g.items.map((x, i) => (
                        <li key={i} className="flex gap-3">
                          <span className="mt-[0.55rem] size-1.5 shrink-0 rounded-full bg-warn" aria-hidden />
                          <div className="min-w-0 text-sm leading-relaxed text-muted">
                            {(x.lead || x.notTested) && (
                              <p className="flex flex-wrap items-center gap-x-2 gap-y-1">
                                {x.lead && <strong className="font-semibold text-ink">{x.lead}</strong>}
                                {x.notTested && <Badge>Not tested</Badge>}
                              </p>
                            )}
                            <p className="[overflow-wrap:anywhere]">
                              <Rich text={sentenceCase(x.text)} />
                            </p>
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            )}

            <div>
              <h3 className="font-display text-lg font-semibold">Evidence &amp; references</h3>
              <div className="mt-3 flex gap-2.5 rounded-lg border border-line bg-panel px-3.5 py-3 text-sm leading-relaxed text-muted">
                <Info className="mt-0.5 size-4 shrink-0 text-subtle" aria-hidden />
                <p>{rule.referencesNote}</p>
              </div>
              {/* Grouped by kind; each item is a bullet with the title link, a meta line, then why it matters.
                  role=list: Safari drops list semantics from a list-style:none <ul>. */}
              {REF_GROUPS.map((g) => {
                const items = rule.references.filter((x) => g.types.includes(x.type));
                if (!items.length) return null;
                return (
                  <div key={g.label} className="mt-6">
                    <h4 className="text-xs font-semibold uppercase tracking-[0.08em] text-subtle">{g.label}</h4>
                    <ul role="list" className="mt-3 space-y-5">
                      {items.map((x) => (
                        <li key={x.url} className="flex gap-3">
                          <span className="mt-[0.55rem] size-1.5 shrink-0 rounded-full bg-signal" aria-hidden />
                          <div className="min-w-0">
                            <a
                              href={x.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="block text-[14.5px] font-medium leading-snug text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal [overflow-wrap:anywhere]"
                            >
                              <Rich text={x.title} />
                              <ArrowUpRight className="ml-0.5 inline size-3.5 align-[-2px] text-subtle" aria-hidden />
                              <span className="sr-only"> (opens in a new tab)</span>
                            </a>
                            <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-subtle">
                              <Badge variant={x.type === "kev" ? "warn" : "default"}>{refLabel(x)}</Badge>
                              {x.publisher && <span>{x.publisher}</span>}
                              {x.date && <time dateTime={x.date}>{x.date}</time>}
                            </div>
                            {x.why && <p className="mt-1.5 text-sm leading-relaxed text-muted">{x.why}</p>}
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>
                );
              })}
            </div>
          </TabsContent>

          {rule.mechanism && (
            <TabsContent value="mechanism">
              <MechanismView m={rule.mechanism} />
            </TabsContent>
          )}

          <TabsContent value="rule">
            <div className="overflow-hidden rounded-lg border border-line bg-panel">
              <div className="flex items-center justify-between gap-3 border-b border-line px-3 py-1.5">
                <span className="truncate font-mono text-xs text-subtle">{rule.file}</span>
                <div className="flex shrink-0 gap-1">
                  <CopyButton text={rule.text} label="Copy" className="h-7 border-transparent bg-transparent px-2 text-xs" />
                  <Button asChild variant="ghost" size="sm" className="h-7 px-2 text-xs">
                    <a href={rule.download} download={rule.file}>
                      <Download /> Download
                    </a>
                  </Button>
                </div>
              </div>
              <pre tabIndex={0} role="region" aria-label={`${rule.file} source`} className="max-h-[60vh] overflow-auto py-3 focus-visible:outline-offset-[-2px] font-mono text-[12.5px] leading-relaxed">
                <code className="grid grid-cols-[auto_1fr]">
                  {lines.map((l, i) => (
                    <React.Fragment key={i}>
                      <span className="select-none pl-3 pr-4 text-right text-subtle">{i + 1}</span>
                      <span className="pr-4 text-ink/90 whitespace-pre">{l || " "}</span>
                    </React.Fragment>
                  ))}
                </code>
              </pre>
            </div>
          </TabsContent>

          <TabsContent value="use" className="space-y-6">
            <p className="text-sm leading-relaxed text-muted">
              <code className="rounded-[4px] border border-line bg-panel-2 px-1 font-mono text-[0.86em] text-ink">$SKILLS</code> is the folder the skills are installed in, for example{" "}
              <code className="rounded-[4px] border border-line bg-panel-2 px-1 font-mono text-[0.86em] text-ink">~/.agents/skills</code> or a project's{" "}
              <code className="rounded-[4px] border border-line bg-panel-2 px-1 font-mono text-[0.86em] text-ink">.claude/skills</code>. Install them from the public repository —{" "}
              <a href="docs.html#install" className="text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal">
                see Install
              </a>
              .
            </p>
            {(
              [
                ["prereq", "Prerequisites"],
                ["rule", "Install, test and deploy the rule"],
              ] as const
            ).map(([section, heading]) => (
              <section key={section} aria-labelledby={`use-${section}`} className="space-y-5">
                <h3 id={`use-${section}`} className="font-display text-lg font-semibold">
                  {heading}
                </h3>
                <ol role="list" className="space-y-6">
                  {steps
                    .filter((s) => s.section === section)
                    .map((s, i) => (
                      <li key={s.title} className="grid grid-cols-[1.75rem_1fr] gap-3">
                        <span className="mt-0.5 inline-flex size-7 items-center justify-center rounded-md border border-line-strong text-xs font-semibold text-muted" aria-hidden>
                          {i + 1}
                        </span>
                        <div className="min-w-0 space-y-2.5">
                          <p className="text-[15px] font-medium text-ink">{s.title}</p>
                          {s.body && (
                            <p className="text-sm leading-relaxed text-muted">
                              <Rich text={s.body} />
                            </p>
                          )}
                          {s.code && <CodeBlock code={s.code} label={s.title} />}
                          {s.requestTrace && (
                            <p className="text-sm leading-relaxed text-muted">
                              No suitable trace? Use the example run's traces:{" "}
                              <a href={runDetailsHref(rule)} className="text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal">
                                Run files
                              </a>
                              .
                            </p>
                          )}
                        </div>
                      </li>
                    ))}
                </ol>
              </section>
            ))}
          </TabsContent>

          <TabsContent value="prompt" className="space-y-4">
            <p className="text-sm leading-relaxed text-muted">
              Paste this into your agent (Claude Code, or any agent on a machine with the skills installed). It downloads only the rule file, lints it, installs it and tests it on pcaps you provide, and stops before any commit unless you reply PR: yes.
            </p>
            <div className="overflow-hidden rounded-lg border border-signal/30 bg-panel">
              <div className="flex items-center justify-between gap-3 border-b border-line px-3 py-2">
                <span className="inline-flex items-center gap-1.5 text-xs text-subtle">
                  <Bot className="size-3.5 text-signal" aria-hidden /> Prompt for your AI agent
                </span>
                <CopyButton text={prompt} label="Copy prompt" />
              </div>
              <pre tabIndex={0} role="region" aria-label="Prompt text" className="max-h-[55vh] overflow-auto focus-visible:outline-offset-[-2px] whitespace-pre-wrap px-4 py-4 font-mono text-[12.5px] leading-relaxed text-ink/90 [overflow-wrap:anywhere]">{prompt}</pre>
            </div>
          </TabsContent>
        </div>
      </Tabs>
    </div>
  );
}

// Attack-type filter options: every tag in the catalog, by number of rules, then by name.
const TAG_OPTIONS = [...new Set(RULES.flatMap((r) => r.tags))].sort(
  (a, b) => RULES.filter((r) => r.tags.includes(b)).length - RULES.filter((r) => r.tags.includes(a)).length || a.localeCompare(b),
);

const readHash = () => {
  if (typeof window === "undefined") return "";
  const raw = window.location.hash.replace(/^#/, "");
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw; // a malformed escape such as "#%" must not break the page
  }
};

export default function Catalog() {
  const [query, setQuery] = React.useState("");
  const [engine, setEngine] = React.useState<Filter<Engine>>("all");
  const [status, setStatus] = React.useState<Filter<"COMPLETE" | "PARTIAL" | "WONT_FIX">>("all");
  const [role, setRole] = React.useState<Filter<Role>>("all");
  const [tag, setTag] = React.useState<string>("all");
  const [openSlug, setOpenSlug] = React.useState<string | null>(null);
  // The element that opened the detail panel, and the last rule shown, so closing the panel returns focus there.
  const openerRef = React.useRef<HTMLElement | null>(null);
  const searchRef = React.useRef<HTMLInputElement>(null);
  const lastSlugRef = React.useRef<string | null>(null);
  React.useEffect(() => {
    if (openSlug) lastSlugRef.current = openSlug;
  }, [openSlug]);

  // Deep links: catalog.html#<slug> opens that rule; the hash follows the open rule.
  React.useEffect(() => {
    const sync = () => {
      const h = readHash();
      setOpenSlug(RULES.some((r) => r.slug === h) ? h : null);
    };
    sync();
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);
  const open = (slug: string | null) => {
    if (slug && !openSlug) {
      const active = document.activeElement;
      openerRef.current = active instanceof HTMLElement && active !== document.body ? active : null;
    }
    setOpenSlug(slug);
    const url = slug ? `#${slug}` : window.location.pathname + window.location.search;
    window.history.replaceState(null, "", url);
  };

  const filters = { query, engine, status, role, tag };
  const match = (r: Rule, skip?: FilterKey) => matchRule(r, filters, skip);
  const results = RULES.filter((r) => match(r));
  // Counts reflect the other active filters, so a chip never promises results it can't show.
  const count = (skip: FilterKey, pred: (r: Rule) => boolean) => RULES.filter((r) => match(r, skip) && pred(r)).length;
  const selected = RULES.find((r) => r.slug === openSlug) ?? null;
  const filtered = query !== "" || engine !== "all" || status !== "all" || role !== "all" || tag !== "all";

  const runs = new Set(RULES.map((r) => r.run.folder)).size;
  const complete = RULES.filter((r) => r.status === "COMPLETE").length;
  const partial = RULES.filter((r) => r.status === "PARTIAL").length;
  // WONT_FIX exists only for reviewed rules: its count, filter chip and explainer show once a rule has it.
  const wontFix = RULES.filter((r) => r.status === "WONT_FIX").length;

  return (
    <Layout page="catalog">
      <div className="relative">
        <div className="bg-grid pointer-events-none absolute inset-0 -top-16" aria-hidden />
        <div className="relative mx-auto max-w-6xl px-4 pb-10 pt-14 sm:px-6 md:pt-20">
          <h1 className="font-display text-[clamp(2.4rem,5.5vw,3.8rem)] font-bold leading-none tracking-[-0.04em]">Rule catalog</h1>
          <p className="mt-5 max-w-2xl text-[17px] leading-relaxed text-muted text-pretty">
            Every rule written, converted or reviewed in an example run of these skills: what it detects, tagged by attack type, public references on the attack, its status, the rule file and how to install, deploy and test it on your own traffic. Download a rule, or copy a prompt that has your agent install and test it.
          </p>
          <div className="mt-5 flex flex-wrap items-center gap-3">
            <RunFiles />
            <p className="text-sm text-subtle">Test traces, full run reports, logs and provenance are in each run's folder on GitHub.</p>
          </div>
          <dl className="mt-8 flex flex-wrap gap-x-10 gap-y-4">
            {[
              { k: "rules", v: RULES.length },
              { k: "example runs", v: runs },
              { k: "COMPLETE", v: complete },
              { k: "PARTIAL", v: partial },
              ...(wontFix ? [{ k: "WONT_FIX", v: wontFix }] : []),
            ].map((s) => (
              // <dt> first in the DOM; row-reverse keeps the number-first look.
              <div key={s.k} className="flex flex-row-reverse items-baseline justify-end gap-2">
                <dt className="text-sm text-subtle">{s.k}</dt>
                <dd className="font-display text-3xl font-bold tracking-[-0.03em]">{s.v}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-6 max-w-2xl text-sm leading-relaxed text-subtle">
            COMPLETE means every check of the example run passed. PARTIAL means the run delivered a rule but a check could not be proven; the rule's known limits say what is missing.
            {wontFix > 0 && " WONT_FIX means a review found no fix it could prove and left the rule unchanged."}
          </p>
        </div>
      </div>

      <div className="mx-auto max-w-6xl px-4 pb-24 sm:px-6">
        <div className="z-30 -mx-4 lg:sticky lg:top-16 border-y border-line bg-ground/90 px-4 py-4 backdrop-blur-md sm:mx-0 sm:rounded-xl sm:border sm:px-5">
          <label className="relative block">
            <span className="sr-only">Search rules</span>
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-subtle" aria-hidden />
            <Input ref={searchRef} type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search by name, id, CVE, protocol or attribute" className="pl-9" />
          </label>
          <div className="mt-3 flex flex-col gap-2.5 lg:flex-row lg:flex-wrap lg:gap-x-8">
            <Chips
              label="Engine"
              value={engine}
              onChange={setEngine}
              options={[
                { value: "all", label: "All", count: count("engine", () => true) },
                ...(["mmt-security", "suricata", "snort"] as Engine[]).map((e) => ({ value: e, label: ENGINE_LABEL[e], count: count("engine", (r) => r.engine === e) })),
              ]}
            />
            <Chips
              label="Status"
              value={status}
              onChange={setStatus}
              options={[
                { value: "all", label: "All", count: count("status", () => true) },
                { value: "COMPLETE", label: "Complete", count: count("status", (r) => r.status === "COMPLETE") },
                { value: "PARTIAL", label: "Partial", count: count("status", (r) => r.status === "PARTIAL") },
                ...(wontFix ? [{ value: "WONT_FIX" as const, label: "Won't fix", count: count("status", (r) => r.status === "WONT_FIX") }] : []),
              ]}
            />
            <Chips
              label="Origin"
              value={role}
              onChange={setRole}
              options={[
                { value: "all", label: "All", count: count("role", () => true) },
                ...(["generated", "converted", "reviewed", "source"] as Role[]).map((x) => ({ value: x, label: ROLE_SHORT[x], count: count("role", (r) => r.role === x) })),
              ]}
            />
            <Chips
              label="Attack type"
              value={tag}
              onChange={setTag}
              options={[{ value: "all", label: "All", count: count("tag", () => true) }, ...TAG_OPTIONS.map((t) => ({ value: t, label: t, count: count("tag", (r) => r.tags.includes(t)) }))]}
            />
          </div>
        </div>

        <div className="mt-6 flex items-center justify-between gap-4 text-sm text-subtle" aria-live="polite">
          <span>
            Showing <span className="text-ink">{results.length}</span> of {RULES.length} rules
          </span>
          {filtered && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setQuery("");
                setEngine("all");
                setStatus("all");
                setRole("all");
                setTag("all");
                // This button unmounts once nothing is filtered: move focus before it goes.
                searchRef.current?.focus();
              }}
            >
              Clear filters
            </Button>
          )}
        </div>

        <h2 className="sr-only">Rules</h2>
        {results.length === 0 ? (
          <div className="mt-6 flex flex-col items-center rounded-xl border border-dashed border-line-strong px-6 py-16 text-center">
            <SearchX className="size-6 text-subtle" aria-hidden />
            <p className="mt-4 text-[15px] text-ink">No rule matches these filters. Clear the search or pick another engine.</p>
            <p className="mt-2 text-sm text-muted">
              No rule for this attack yet?{" "}
              <a href={ruleRequestHref(query)} className="text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal">
                Request one
              </a>
            </p>
          </div>
        ) : (
          <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {results.map((r) => (
              <RuleCard key={r.slug} rule={r} onOpen={() => open(r.slug)} />
            ))}
          </div>
        )}
      </div>

      <Sheet open={selected !== null} onOpenChange={(v) => !v && open(null)}>
        <SheetContent
          onCloseAutoFocus={(e) => {
            // Controlled sheet with no Dialog.Trigger: Radix would focus <body>. Return to the opener, else the rule's card.
            e.preventDefault();
            const opener = openerRef.current?.isConnected ? openerRef.current : null;
            const slug = lastSlugRef.current;
            const card = slug ? document.querySelector<HTMLElement>(`[data-rule-slug="${CSS.escape(slug)}"]`) : null;
            (opener ?? card)?.focus();
            openerRef.current = null;
          }}
        >
          {selected && (
            <RuleDetail
              key={selected.slug}
              rule={selected}
              onSelect={(s) => open(s)}
              onTag={(t) => {
                // Apply the tag filter and close the panel so the filtered grid is in view.
                setTag(t);
                open(null);
              }}
            />
          )}
        </SheetContent>
      </Sheet>
    </Layout>
  );
}
