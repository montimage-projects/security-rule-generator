import * as React from "react";
import { cn } from "@/lib/utils";

/** A missing fact, kept visible on purpose until someone supplies it. */
export function Gap({ children }: { children: React.ReactNode }) {
  return (
    <mark className="rounded-[3px] border border-dashed border-line-strong bg-transparent px-1 font-mono text-[0.86em] text-warn [box-decoration-break:clone]">
      {children}
    </mark>
  );
}

const TOKEN = /(\[proof needed[^\]]*\])|`([^`]+)`|\*\*([^*]+)\*\*|\[([^\]]+)\]\(((?:https?:\/\/|mailto:|#)[^)\s]+)\)/g;

/** Inline formatter for copy and report text: `code`, **bold**, [links](url) and gap markers. */
export function Rich({ text, className }: { text: string; className?: string }) {
  const out: React.ReactNode[] = [];
  let last = 0;
  let i = 0;
  for (const m of text.matchAll(TOKEN)) {
    if (m.index! > last) out.push(text.slice(last, m.index));
    const key = i++;
    if (m[1]) out.push(<Gap key={key}>{m[1]}</Gap>);
    else if (m[2])
      out.push(
        <code key={key} className="rounded-[4px] border border-line bg-panel-2 px-1 py-px font-mono text-[0.86em] text-ink [overflow-wrap:anywhere]">
          {m[2]}
        </code>,
      );
    else if (m[3]) out.push(<strong key={key} className="font-semibold text-ink">{m[3]}</strong>);
    else if (m[4])
      out.push(
        <a key={key} href={m[5]} className="text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal [overflow-wrap:anywhere]">
          {m[4]}
        </a>,
      );
    last = m.index! + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return <span className={cn(className)}>{out}</span>;
}
