import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 rounded-[4px] border px-1.5 py-0.5 text-[11.5px] font-medium leading-none whitespace-nowrap",
  {
    variants: {
      variant: {
        default: "border-line-strong text-muted",
        signal: "border-signal/40 text-signal",
        warn: "border-warn/40 text-warn",
        solid: "border-line bg-panel-2 text-ink",
      },
    },
    defaultVariants: { variant: "default" },
  },
);

export function Badge({ className, variant, ...props }: React.HTMLAttributes<HTMLSpanElement> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
