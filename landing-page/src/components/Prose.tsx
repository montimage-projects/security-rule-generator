import * as React from "react";
import { cn } from "@/lib/utils";

/** Page shell for the companion pages: narrow reading column with a display title. */
export function DocPage({ title, lead, children, aside }: { title: string; lead?: React.ReactNode; children: React.ReactNode; aside?: React.ReactNode }) {
  return (
    <div className="relative">
      <div className="bg-grid pointer-events-none absolute inset-x-0 -top-16 h-[420px]" aria-hidden />
      <div className="relative mx-auto grid max-w-6xl gap-12 px-4 pb-24 pt-14 sm:px-6 md:pt-20 lg:grid-cols-[1fr_15rem]">
        <article className="min-w-0 max-w-3xl">
          <h1 className="font-display text-[clamp(2.3rem,5vw,3.4rem)] font-bold leading-none tracking-[-0.04em]">{title}</h1>
          {lead && <div className="mt-5 text-[17px] leading-relaxed text-muted text-pretty">{lead}</div>}
          <div className="mt-12 space-y-14">{children}</div>
        </article>
        {aside && <aside className="hidden lg:block">{aside}</aside>}
      </div>
    </div>
  );
}

export function DocSection({ id, title, children, className, level = 2 }: { id?: string; title: string; children: React.ReactNode; className?: string; level?: 2 | 3 }) {
  const Heading = level === 3 ? "h3" : "h2";
  return (
    <section id={id} className={cn("scroll-mt-24", className)}>
      <Heading className={cn("font-display font-semibold tracking-[-0.02em]", level === 3 ? "text-xl" : "text-2xl")}>{title}</Heading>
      <div className="mt-4 space-y-4 text-[15.5px] leading-relaxed text-muted">{children}</div>
    </section>
  );
}

export function Toc({ items }: { items: { id: string; label: string; sub?: boolean }[] }) {
  return (
    <nav aria-label="On this page" className="sticky top-24 border-l border-line pl-4 text-sm">
      <p className="mb-3 font-medium text-ink">On this page</p>
      <ul className="space-y-2">
        {items.map((i) => (
          <li key={i.id} className={cn(i.sub && "pl-3 text-[13px]")}>
            <a href={`#${i.id}`} className="text-muted transition-colors hover:text-ink">
              {i.label}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  );
}
