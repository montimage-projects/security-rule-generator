import { StrictMode, type ComponentType } from "react";
import { createRoot, hydrateRoot } from "react-dom/client";
import "./index.css";

/** Hydrate the prerendered HTML (production build) or render fresh (vite dev). */
export function mount(Page: ComponentType) {
  const root = document.getElementById("root")!;
  const app = (
    <StrictMode>
      <Page />
    </StrictMode>
  );
  if (root.firstElementChild) hydrateRoot(root, app);
  else createRoot(root).render(app);
}
