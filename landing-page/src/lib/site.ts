// The skills repository is private: everything it holds (the six skills, their scripts,
// run reports and traces) is shared on request instead of linked.
export const CONTACT_EMAIL = "luong.nguyen@montimage.eu";
export const CONTACT = `mailto:${CONTACT_EMAIL}`;

// encodeURIComponent leaves ( and ) literal; they must be %28/%29 so the mailto URL can also
// sit inside a [text](url) link that Rich renders.
const enc = (s: string) => encodeURIComponent(s).replace(/\(/g, "%28").replace(/\)/g, "%29");

/** mailto: link builder. RFC 6068: CRLF line breaks in the body. */
export function mailtoHref(subject: string, body: string): string {
  return `${CONTACT}?subject=${enc(subject)}&body=${enc(body)}`;
}

/** mailto: asking Montimage for the skills bundle (the six skills, or a named subset). */
export function skillsRequestHref(): string {
  const body = [
    "Hello Montimage team,",
    "",
    "I would like the SecRulgen skills bundle (the six agent skills and their scripts).",
    "",
    "Skill(s) I am interested in (or \"all six\"): ",
    "Agent I use (e.g. Claude Code, Pi): ",
    "Intended use: ",
    "",
    "Name: ",
    "Organisation: ",
    "",
    "Thank you.",
  ].join("\r\n");
  return mailtoHref("SecRulgen: skills bundle request", body);
}

export type PageId = "index" | "catalog" | "docs" | "changelog" | "privacy";

export const NAV: { id: PageId; label: string; href: string }[] = [
  { id: "catalog", label: "Rule catalog", href: "catalog.html" },
  { id: "docs", label: "Docs", href: "docs.html" },
  { id: "changelog", label: "Changelog", href: "changelog.html" },
];

// Footer order from the landing-page skill: Privacy Policy, (Terms skipped), Changelog, Docs.
export const FOOTER: { label: string; href: string }[] = [
  { label: "Privacy Policy", href: "privacy.html" },
  { label: "Changelog", href: "changelog.html" },
  { label: "Docs", href: "docs.html" },
];
