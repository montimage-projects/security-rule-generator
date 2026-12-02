import * as React from "react";
import { Mail, Menu, X } from "lucide-react";
import { CONTACT, FOOTER, MONTIMAGE_URL, NAV, type PageId } from "@/lib/site";
import { cn } from "@/lib/utils";

function Wordmark() {
  return (
    <a href="index.html" className="group flex items-center gap-2.5" aria-label="SecRuleGen home">
      <img src="logo-icon.svg" alt="" width={30} height={30} className="size-[30px] rounded-[7px]" />
      <span className="font-display text-[19px] font-bold tracking-[-0.02em]">
        <span className="font-medium text-muted">Sec</span>RuleGen
      </span>
    </a>
  );
}

export function Layout({ page, children }: { page: PageId; children: React.ReactNode }) {
  const [open, setOpen] = React.useState(false);
  const isCurrent = (n: { id: string; also?: PageId[] }) => page === n.id || (n.also ?? []).includes(page);
  return (
    <div className="relative flex min-h-screen flex-col overflow-x-clip">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-3 focus:z-[60] focus:rounded-md focus:bg-ink focus:px-3 focus:py-2 focus:text-ground">
        Skip to content
      </a>
      <header className="sticky top-0 z-40 border-b border-line/80 bg-ground/80 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
          <Wordmark />
          <nav aria-label="Main" className="hidden items-center gap-1 md:flex">
            {NAV.map((n) => (
              <a
                key={n.id}
                href={n.href}
                aria-current={isCurrent(n) ? "page" : undefined}
                className={cn(
                  "rounded-md px-3 py-2 text-sm text-muted transition-colors hover:text-ink",
                  isCurrent(n) && "text-ink shadow-[inset_0_-2px_0_0_var(--color-signal)] rounded-none",
                )}
              >
                {n.label}
              </a>
            ))}
            <a href={CONTACT} className="ml-2 inline-flex items-center gap-1 rounded-md border border-line-strong px-3 py-1.5 text-sm text-ink transition-colors hover:border-signal">
              Contact <Mail className="size-3.5" />
            </a>
          </nav>
          <button
            type="button"
            className="inline-flex size-10 items-center justify-center rounded-md text-ink hover:bg-white/5 md:hidden cursor-pointer"
            aria-expanded={open}
            aria-controls="mobile-nav"
            aria-label={open ? "Close menu" : "Open menu"}
            onClick={() => setOpen((v) => !v)}
          >
            {open ? <X className="size-5" /> : <Menu className="size-5" />}
          </button>
        </div>
        {open && (
          <nav id="mobile-nav" aria-label="Main" className="border-t border-line px-4 pb-4 pt-2 md:hidden">
            {[...NAV, { id: "contact", label: "Contact", href: CONTACT }].map((n) => (
              <a key={n.id} href={n.href} aria-current={isCurrent(n) ? "page" : undefined} className={cn("block rounded-md px-2 py-3 text-[15px] text-muted hover:text-ink", isCurrent(n) && "text-ink")}>
                {n.label}
              </a>
            ))}
          </nav>
        )}
      </header>

      <main id="main" className="flex-1">
        {children}
      </main>

      <footer className="border-t border-line">
        <div className="mx-auto flex max-w-6xl flex-col gap-6 px-4 py-10 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <div className="flex flex-col gap-2">
            <Wordmark />
            <p className="text-sm text-subtle">Agent skills for tested mmt-security, Snort 3 and Suricata 7 rules. Apache-2.0.</p>
          </div>
          <nav aria-label="Footer" className="flex flex-wrap gap-x-6 gap-y-2 text-sm">
            {FOOTER.map((f) => (
              <a key={f.href} href={f.href} className="text-muted transition-colors hover:text-ink">
                {f.label}
              </a>
            ))}
            <a href={CONTACT} className="text-muted transition-colors hover:text-ink">
              Contact
            </a>
          </nav>
        </div>
        <div className="border-t border-line">
          <div className="mx-auto flex max-w-6xl flex-col gap-3 px-4 py-6 text-sm text-subtle sm:flex-row sm:items-center sm:justify-between sm:px-6">
            <a href={MONTIMAGE_URL} target="_blank" rel="noopener" className="group inline-flex items-center gap-3 text-muted transition-colors hover:text-ink" aria-label="Montimage website (opens in a new tab)">
              <span>A project by</span>
              <img src="montimage-logo-white.png" alt="Montimage" width={130} height={24} className="h-6 w-auto" />
            </a>
            <a href={MONTIMAGE_URL} target="_blank" rel="noopener" className="text-muted transition-colors hover:text-ink">
              www.montimage.eu
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}

/** Section scaffold shared by every page: an optional sans eyebrow, a display heading, content. */
export function Section({ id, eyebrow, title, intro, children, className }: { id?: string; eyebrow?: string; title: React.ReactNode; intro?: React.ReactNode; children?: React.ReactNode; className?: string }) {
  return (
    <section id={id} className={cn("mx-auto max-w-6xl px-4 py-20 sm:px-6 md:py-28", className)}>
      {eyebrow && <p className="mb-3 text-sm font-medium text-signal">{eyebrow}</p>}
      <h2 className="max-w-3xl font-display text-[clamp(1.9rem,4vw,2.9rem)] font-semibold leading-[1.05] tracking-[-0.03em] text-balance">{title}</h2>
      {intro && <div className="mt-5 max-w-2xl text-[17px] leading-relaxed text-muted text-pretty">{intro}</div>}
      {children}
    </section>
  );
}
