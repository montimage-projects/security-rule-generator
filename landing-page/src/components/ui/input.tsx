import * as React from "react";
import { cn } from "@/lib/utils";

export function Input({ className, ...props }: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        "h-11 w-full rounded-md border border-line-strong bg-panel px-3 text-[15px] text-ink placeholder:text-subtle transition-colors focus-visible:border-signal focus-visible:outline-none",
        className,
      )}
      {...props}
    />
  );
}
