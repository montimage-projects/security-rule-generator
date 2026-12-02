import { StrictMode, type ComponentType } from "react";
import { renderToString } from "react-dom/server";
import Landing from "@/pages/Landing";
import Catalog from "@/pages/Catalog";
import Docs from "@/pages/Docs";
import Changelog from "@/pages/Changelog";
import Privacy from "@/pages/Privacy";
import CaseStudy from "@/pages/CaseStudy";
import CaseStudyKitsune from "@/pages/CaseStudyKitsune";
import CaseStudyAttackUs26 from "@/pages/CaseStudyAttackUs26";

const PAGES: Record<string, ComponentType> = { index: Landing, catalog: Catalog, docs: Docs, changelog: Changelog, privacy: Privacy, "tii-ssrc-23": CaseStudy, kitsune: CaseStudyKitsune, "attack-us26": CaseStudyAttackUs26 };

export function render(page: string) {
  const Page = PAGES[page];
  return renderToString(
    <StrictMode>
      <Page />
    </StrictMode>,
  );
}
