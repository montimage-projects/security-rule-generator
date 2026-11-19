import * as React from "react";
import { Check, Copy } from "lucide-react";
import { Button, type ButtonProps } from "@/components/ui/button";

export function CopyButton({ text, label = "Copy", copiedLabel = "Copied", ...props }: { text: string; label?: string; copiedLabel?: string } & ButtonProps) {
  const [copied, setCopied] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setFailed(false);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setFailed(true);
    }
  }
  return (
    <Button variant="outline" size="sm" onClick={copy} aria-live="polite" {...props}>
      {copied ? <Check className="text-signal" /> : <Copy />}
      {copied ? copiedLabel : failed ? "Select and copy" : label}
    </Button>
  );
}
