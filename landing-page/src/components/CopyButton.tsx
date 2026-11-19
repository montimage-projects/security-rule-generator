import * as React from "react";
import { Check, Copy } from "lucide-react";
import { Button, type ButtonProps } from "@/components/ui/button";

export function CopyButton({ text, label = "Copy", copiedLabel = "Copied", ...props }: { text: string; label?: string; copiedLabel?: string } & ButtonProps) {
  const [copied, setCopied] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  // Announced through a sibling live region: the button's own text (or a static aria-label) is not re-read on change.
  const [announcement, setAnnouncement] = React.useState("");
  async function copy() {
    setAnnouncement("");
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setFailed(false);
      setAnnouncement("Copied to clipboard");
      window.setTimeout(() => {
        setCopied(false);
        setAnnouncement("");
      }, 1800);
    } catch {
      setFailed(true);
      setAnnouncement("Copy failed, select the text manually");
    }
  }
  return (
    <>
      <Button variant="outline" size="sm" onClick={copy} {...props}>
        {copied ? <Check className="text-signal" /> : <Copy />}
        {copied ? copiedLabel : failed ? "Select and copy" : label}
      </Button>
      <span role="status" aria-live="polite" className="sr-only">
        {announcement}
      </span>
    </>
  );
}
