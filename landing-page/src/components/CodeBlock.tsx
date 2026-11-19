import { CopyButton } from "@/components/CopyButton";
import { cn } from "@/lib/utils";

export function CodeBlock({ code, title, className, wrap = false }: { code: string; title?: string; className?: string; wrap?: boolean }) {
  return (
    <div className={cn("overflow-hidden rounded-lg border border-line bg-panel", className)}>
      <div className="flex items-center justify-between gap-3 border-b border-line px-3 py-1.5">
        <span className="truncate text-xs text-subtle">{title ?? "shell"}</span>
        <CopyButton text={code} className="h-7 border-transparent bg-transparent px-2 text-xs" aria-label={`Copy ${title ?? "command"}`} />
      </div>
      <pre tabIndex={0} role="region" aria-label={title ?? "Shell command"} className={cn("overflow-x-auto px-4 py-3 font-mono text-[13px] leading-relaxed text-ink", wrap && "whitespace-pre-wrap [overflow-wrap:anywhere]")}>
        <code>{code}</code>
      </pre>
    </div>
  );
}
