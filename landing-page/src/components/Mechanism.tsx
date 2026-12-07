import * as React from "react";
import { ArrowUpRight, FileText, FlaskConical } from "lucide-react";
import { Rich } from "@/components/Rich";
import type { Mechanism, MechanismBlock } from "@/lib/catalog";

// Mermaid is loaded only in the browser, on first use: the prerender (SSR) and pages without a
// diagram never load it. Bundled with the site, so no third-party request (see the privacy page).
type MermaidApi = typeof import("mermaid").default;
let mermaidReady: Promise<MermaidApi> | null = null;
function loadMermaid() {
  mermaidReady ??= import("mermaid").then(({ default: mermaid }) => {
    // The site palette (src/index.css): ground #141414, panels #1a1a1a/#202020, lines #2c2c2c/#424242,
    // ink #fafafa, muted #a3a3a3, the one accent gold #e9ab34.
    mermaid.initialize({
      startOnLoad: false,
      securityLevel: "strict",
      theme: "base",
      fontFamily: '"IBM Plex Sans", ui-sans-serif, sans-serif',
      themeVariables: {
        darkMode: true,
        background: "#141414",
        fontSize: "14px",
        primaryColor: "#202020",
        primaryTextColor: "#fafafa",
        primaryBorderColor: "#424242",
        secondaryColor: "#1a1a1a",
        tertiaryColor: "#1a1a1a",
        lineColor: "#a3a3a3",
        textColor: "#fafafa",
        mainBkg: "#202020",
        actorBkg: "#202020",
        actorBorder: "#e9ab34",
        actorTextColor: "#fafafa",
        actorLineColor: "#424242",
        signalColor: "#d4d4d4",
        signalTextColor: "#fafafa",
        labelBoxBkgColor: "#1a1a1a",
        labelBoxBorderColor: "#424242",
        labelTextColor: "#fafafa",
        loopTextColor: "#a3a3a3",
        noteBkgColor: "#2a2417",
        noteBorderColor: "#b9852a",
        noteTextColor: "#fafafa",
        activationBkgColor: "#2c2c2c",
        activationBorderColor: "#a3a3a3",
        sequenceNumberColor: "#141414",
        nodeBorder: "#424242",
        clusterBkg: "#1a1a1a",
        clusterBorder: "#424242",
        edgeLabelBackground: "#1a1a1a",
      },
      // Long messages wrap and actors sit closer, so a diagram is drawn narrow enough to fit a phone
      // without shrinking its text much (the panel then scales any remaining width down; see below).
      sequence: { useMaxWidth: false, mirrorActors: false, wrap: true, width: 110, actorMargin: 24, messageMargin: 28, boxMargin: 6, noteMargin: 8 },
      flowchart: { useMaxWidth: false },
    });
    return mermaid;
  });
  return mermaidReady;
}
let diagramSeq = 0;

// Below the sm breakpoint the panel is a phone's width: a left-to-right flowchart is drawn top to
// bottom and a sequence diagram's actors sit closer, so the diagram fits without tiny text.
const NARROW = "(max-width: 639px)";
function useNarrow() {
  return React.useSyncExternalStore(
    (cb) => {
      const q = window.matchMedia(NARROW);
      q.addEventListener("change", cb);
      return () => q.removeEventListener("change", cb);
    },
    () => window.matchMedia(NARROW).matches,
    () => false,
  );
}
function forNarrow(code: string) {
  return /^\s*sequenceDiagram\b/.test(code)
    ? '%%{init: {"sequence": {"width": 84, "actorMargin": 14}}}%%\n' + code
    : code.replace(/^(\s*(?:flowchart|graph)\s+)(?:LR|RL)\b/m, "$1TB").replace(/^(\s*direction\s+)(?:LR|RL)\b/gm, "$1TB");
}

/** The diagram's kind for its accessible name, from its first statement (front matter and %% lines skipped). */
function diagramKind(code: string) {
  const head = code.replace(/^\s*---\r?\n[\s\S]*?\r?\n---\s*(?:\r?\n|$)/, "").split("\n").map((l) => l.trim()).find((l) => l && !l.startsWith("%%")) ?? "";
  if (/^sequenceDiagram\b/.test(head)) return "sequence diagram";
  if (/^(?:flowchart|graph)\b/.test(head)) return "flowchart";
  return "diagram";
}

/** A Mermaid diagram, drawn in the browser. Until it is drawn, or if it cannot be, the source shows. */
export function MermaidDiagram({ code, label }: { code: string; label: string }) {
  const [svg, setSvg] = React.useState<string | null>(null);
  const [failed, setFailed] = React.useState(false);
  const narrow = useNarrow();
  React.useEffect(() => {
    const drawn = narrow ? forNarrow(code) : code;
    let live = true;
    const id = `mmd-${++diagramSeq}`;
    loadMermaid()
      .then((m) => m.render(id, drawn))
      .then(({ svg }) => live && setSvg(svg))
      .catch(() => {
        document.getElementById(id)?.remove();
        document.getElementById(`d${id}`)?.remove();
        if (live) setFailed(true);
      });
    return () => {
      live = false;
    };
  }, [code, narrow]);
  if (svg)
    return (
      <figure aria-label={label} className="space-y-2">
        {/* The SVG keeps its drawn width but never exceeds the panel: a wide diagram scales down (its viewBox keeps the proportions), so no sideways scroll. */}
        <div role="img" aria-label={label} className="rounded-lg border border-line bg-panel p-4 [&_svg]:mx-auto [&_svg]:block [&_svg]:h-auto [&_svg]:max-w-full" dangerouslySetInnerHTML={{ __html: svg }} />
        <details className="text-xs text-subtle">
          <summary className="cursor-pointer hover:text-ink">Diagram as text</summary>
          <pre className="mt-2 overflow-x-auto rounded-lg border border-line bg-panel px-4 py-3 font-mono text-[12px] leading-relaxed text-ink/90">
            <code>{code.replace(/#59;/g, ";")}</code>
          </pre>
        </details>
      </figure>
    );
  return (
    <pre tabIndex={0} role="region" aria-label={`${label} (diagram source)`} className="overflow-x-auto rounded-lg border border-line bg-panel px-4 py-3 font-mono text-[12.5px] leading-relaxed text-ink/90 focus-visible:outline-offset-[-2px]">
      {failed && <span className="mb-2 block font-sans text-xs text-subtle">Diagram source (it could not be drawn here):</span>}
      <code>{code.replace(/#59;/g, ";")}</code>
    </pre>
  );
}

function Blocks({ blocks, label }: { blocks: MechanismBlock[]; label: string }) {
  return (
    <>
      {blocks.map((b, i) => {
        if (b.type === "p")
          return (
            <p key={i} className="text-[15px] leading-relaxed text-ink/90 [overflow-wrap:anywhere]">
              <Rich text={b.text} />
            </p>
          );
        if (b.type === "list")
          return (
            <ul key={i} role="list" className="space-y-2">
              {b.items.map((x, j) => (
                <li key={j} className="flex gap-3 text-sm leading-relaxed text-muted">
                  <span className="mt-[0.55rem] size-1.5 shrink-0 rounded-full bg-line-strong" aria-hidden />
                  <span className="min-w-0 [overflow-wrap:anywhere]">
                    <Rich text={x} />
                  </span>
                </li>
              ))}
            </ul>
          );
        if (b.type === "table") {
          const [head, ...rows] = b.rows;
          return (
            <div key={i} tabIndex={0} role="region" aria-label={`${label}: table`} className="overflow-x-auto rounded-lg border border-line focus-visible:outline-offset-[-2px]">
              <table className="w-full text-left text-[13px]">
                <thead className="bg-panel-2 text-subtle">
                  <tr>
                    {head.map((c, j) => (
                      <th key={j} scope="col" className="px-3 py-2 font-medium">
                        <Rich text={c} />
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-line text-muted">
                  {rows.map((r, j) => (
                    <tr key={j}>
                      {r.map((c, k) => (
                        <td key={k} className="px-3 py-2 align-top [overflow-wrap:anywhere]">
                          <Rich text={c} />
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          );
        }
        if (b.type === "mermaid") return <MermaidDiagram key={i} code={b.code} label={`${label}: ${diagramKind(b.code)}`} />;
        return (
          <pre key={i} tabIndex={0} role="region" aria-label={`${label}: code`} className="overflow-x-auto rounded-lg border border-line bg-panel px-4 py-3 font-mono text-[12.5px] leading-relaxed text-ink/90 focus-visible:outline-offset-[-2px]">
            <code>{b.code}</code>
          </pre>
        );
      })}
    </>
  );
}

const linkCls = "text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal [overflow-wrap:anywhere]";

/** How the attack happens, from the cyberlab lab that produced the rule's test traffic (mechanism.md and mission.md). */
export function MechanismView({ m }: { m: Mechanism }) {
  return (
    <div className="space-y-8">
      <div className="flex gap-3 rounded-lg border border-line bg-panel px-3.5 py-3 text-sm leading-relaxed text-muted">
        <FlaskConical className="mt-0.5 size-4 shrink-0 text-signal" aria-hidden />
        <p>
          Written for the cyberlab lab that produced this rule's test traffic:{" "}
          <a href={m.lab.url} className={linkCls}>
            {m.lab.name}
          </a>
          . It says who attacks whom, how the attack works, and what each lab trace holds. The lab is a stand-in for real networks, so read it as the attack's mechanism, not a record of an incident.
        </p>
      </div>

      <section aria-labelledby="mech-how" className="space-y-4">
        <h3 id="mech-how" className="font-display text-lg font-semibold">
          {m.title}
        </h3>
        <Blocks blocks={m.intro} label={m.title} />
      </section>

      {(m.standards || m.method) && (
        <dl className="divide-y divide-line border-y border-line">
          {m.standards && (
            <div className="grid gap-1 py-3 text-sm sm:grid-cols-[8.5rem_1fr] sm:gap-3">
              <dt className="text-subtle">Standards</dt>
              <dd className="min-w-0 leading-relaxed text-ink [overflow-wrap:anywhere]">
                <Rich text={m.standards} />
              </dd>
            </div>
          )}
          {m.method && (
            <div className="grid gap-1 py-3 text-sm sm:grid-cols-[8.5rem_1fr] sm:gap-3">
              <dt className="text-subtle">Method followed</dt>
              <dd className="min-w-0 leading-relaxed text-ink [overflow-wrap:anywhere]">
                <Rich text={m.method} />
              </dd>
            </div>
          )}
        </dl>
      )}

      {m.sections.map((s, i) => (
        <section key={i} aria-labelledby={`mech-s${i}`} className="space-y-4">
          <h3 id={`mech-s${i}`} className="font-display text-base font-semibold">
            {s.heading}
          </h3>
          <Blocks blocks={s.blocks} label={s.heading ?? m.title} />
        </section>
      ))}

      {m.traceDocs.length > 0 && (
        <section aria-labelledby="mech-traces">
          <h3 id="mech-traces" className="font-display text-base font-semibold">
            Trace documents
          </h3>
          <p className="mt-2 text-sm leading-relaxed text-muted">Per trace: the addresses of attacker and victim, the exchange frame by frame, what was checked and how to reproduce it. On GitHub; the site does not serve captures.</p>
          <ul role="list" className="mt-3 flex flex-wrap gap-2">
            {m.traceDocs.map((d) => (
              <li key={d.url}>
                <a href={d.url} className="inline-flex items-center gap-1.5 rounded-md border border-line px-2.5 py-1 text-[13px] text-muted transition-colors hover:border-signal hover:text-ink">
                  <FileText className="size-3.5 text-subtle" aria-hidden />
                  {d.label}
                </a>
              </li>
            ))}
          </ul>
        </section>
      )}

      {m.references.length > 0 && (
        <section aria-labelledby="mech-refs">
          <h3 id="mech-refs" className="font-display text-base font-semibold">
            Mechanism references
          </h3>
          <ul role="list" className="mt-3 space-y-3">
            {m.references.map((r, i) => (
              <li key={i} className="flex gap-3 text-sm leading-relaxed text-muted">
                <span className="mt-[0.55rem] size-1.5 shrink-0 rounded-full bg-signal" aria-hidden />
                <span className="min-w-0 [overflow-wrap:anywhere]">
                  {r.url ? (
                    <a href={r.url} target="_blank" rel="noopener noreferrer" className={linkCls}>
                      <Rich text={r.label} />
                      <ArrowUpRight className="ml-0.5 inline size-3.5 align-[-2px] text-subtle" aria-hidden />
                      <span className="sr-only"> (opens in a new tab)</span>
                    </a>
                  ) : (
                    <Rich text={r.label} />
                  )}
                  {r.note && (
                    <>
                      {" — "}
                      <Rich text={r.note} />
                    </>
                  )}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
