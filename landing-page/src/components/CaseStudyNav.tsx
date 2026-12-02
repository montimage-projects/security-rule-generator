import { cn } from "@/lib/utils";

// The case-study pages, newest first. Each page shows this switcher above its hero eyebrow.
export const CASE_STUDIES = [
  { id: "attack-us26", label: "ATT&CK US26 (pilot)", href: "attack-us26.html" },
  { id: "kitsune", label: "Kitsune (NDSS 2018)", href: "kitsune.html" },
  { id: "tii-ssrc-23", label: "TII-SSRC-23", href: "tii-ssrc-23.html" },
] as const;

export function CaseStudyNav({ current }: { current: (typeof CASE_STUDIES)[number]["id"] }) {
  return (
    <nav aria-label="Case studies" className="flex flex-wrap gap-2">
      {CASE_STUDIES.map((c) => (
        <a
          key={c.id}
          href={c.href}
          aria-current={c.id === current ? "page" : undefined}
          className={cn(
            "rounded-full border px-3 py-1 text-[13px] transition-colors",
            c.id === current ? "border-signal/60 text-ink" : "border-line text-muted hover:border-line-strong hover:text-ink",
          )}
        >
          {c.label}
        </a>
      ))}
    </nav>
  );
}
