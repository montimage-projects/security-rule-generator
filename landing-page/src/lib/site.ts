// The skills repository is public: github.com/montimage-projects/security-rule-generator.
// Each rule's run files (traces, report, logs, provenance) are in its examples/ folder there.
export const REPO_URL = "https://github.com/montimage-projects/security-rule-generator";
export const EXAMPLES_URL = `${REPO_URL}/tree/main/examples`;
export const MONTIMAGE_URL = "https://www.montimage.eu";
export const CONTACT_EMAIL = "luong.nguyen@montimage.eu";
export const CONTACT = `mailto:${CONTACT_EMAIL}`;

// encodeURIComponent leaves ( and ) literal; they must be %28/%29 so the mailto URL can also
// sit inside a [text](url) link that Rich renders.
const enc = (s: string) => encodeURIComponent(s).replace(/\(/g, "%28").replace(/\)/g, "%29");

/** mailto: link builder. RFC 6068: CRLF line breaks in the body. */
export function mailtoHref(subject: string, body: string): string {
  return `${CONTACT}?subject=${enc(subject)}&body=${enc(body)}`;
}

export type PageId = "index" | "catalog" | "docs" | "changelog" | "privacy" | "tii-ssrc-23" | "kitsune" | "attack-us26";

// `also`: other pages under the same nav item (it shows as current on them too).
export const NAV: { id: PageId; label: string; href: string; also?: PageId[] }[] = [
  { id: "catalog", label: "Rule catalog", href: "catalog.html" },
  { id: "kitsune", label: "Case studies", href: "kitsune.html", also: ["tii-ssrc-23", "attack-us26"] },
  { id: "docs", label: "Docs", href: "docs.html" },
  { id: "changelog", label: "Changelog", href: "changelog.html" },
];

// Footer order from the landing-page skill: Privacy Policy, (Terms skipped), Changelog, Docs.
export const FOOTER: { label: string; href: string }[] = [
  { label: "Privacy Policy", href: "privacy.html" },
  { label: "Changelog", href: "changelog.html" },
  { label: "Docs", href: "docs.html" },
];
