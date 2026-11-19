export const GITHUB = "https://github.com/luongnv89/security-rule-generator";
export const blob = (p: string) => `${GITHUB}/blob/HEAD/${p}`;
export const tree = (p: string) => `${GITHUB}/tree/HEAD/${p}`;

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
