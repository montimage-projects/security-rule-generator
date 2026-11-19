import { CopyButton } from "@/components/CopyButton";
import { cn } from "@/lib/utils";

/** `label` names the scrollable region (and its copy button); give each block on a page a unique one. */
export function CodeBlock({ code, title, label, className, wrap = false }: { code: string; title?: string; label?: string; className?: string; wrap?: boolean }) {
  const name = label ?? title ?? "Shell command";
  return (
    <div className={cn("overflow-hidden rounded-lg border border-line bg-panel", className)}>
      <div className="flex items-center justify-between gap-3 border-b border-line px-3 py-1.5">
        <span className="truncate text-xs text-subtle">{title ?? "shell"}</span>
        <CopyButton text={code} className="h-7 border-transparent bg-transparent px-2 text-xs" aria-label={`Copy ${label ?? title ?? "command"}`} />
      </div>
      {/* Inset focus ring: the wrapper's overflow-hidden would clip an outset one. */}
      <pre tabIndex={0} role="region" aria-label={name} className={cn("overflow-x-auto px-4 focus-visible:outline-offset-[-2px] py-3 font-mono text-[13px] leading-relaxed text-ink", wrap && "whitespace-pre-wrap [overflow-wrap:anywhere]")}>
        <code>{code}</code>
      </pre>
    </div>
  );
}
