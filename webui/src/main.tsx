import brandMark from "../../crates/client/assets/icons/brand-mark.svg?inline";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createRoot } from "react-dom/client";
import { WorkspaceMenu } from "./components/workspace-menu";
import { isDesktopShell } from "./components/message-media";
import { App } from "./App";
import { initAppearance, initFontScale } from "./appearance";
import { initBackground } from "./background";
import { installResponsiveTableLabels } from "./responsive-tables";
import "./styles.css";
import "./workspace.css";

// Suppress native browser chrome even while React is starting or recovering.
window.addEventListener("contextmenu", (event) => event.preventDefault());
window.addEventListener("dragstart", (event) => {
  if (event.target instanceof Element && event.target.closest("img, a")) event.preventDefault();
});
window.addEventListener("keydown", (event) => {
  if (event.defaultPrevented || event.isComposing) return;
  const key = event.key.toLowerCase();
  const modifier = event.ctrlKey || event.metaKey;
  if (key === "f5" || (modifier && key === "r")) {
    const refresh = document.querySelector<HTMLButtonElement>("[data-workspace-refresh]");
    if (refresh) { event.preventDefault(); if (!event.repeat) refresh.click(); }
  } else if (
    isDesktopShell() &&
    (key === "f12" ||
      (modifier &&
        (["p", "s", "u"].includes(key) ||
          (event.shiftKey && ["i", "j", "c"].includes(key)))))
  ) {
    event.preventDefault();
  }
});

initAppearance();
initFontScale();
void initBackground();
installResponsiveTableLabels();
const favicon = document.createElement("link");
favicon.rel = "icon";
favicon.href = brandMark;
document.head.append(favicon);

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      staleTime: 5_000,
    },
  },
});

// Expose the commit the bundle was built from: the release gate requires the
// artifact to be traceable, and the embedded single binary ships this bundle.
document.documentElement.dataset.buildCommit = __FUCKIPV6_BUILD_COMMIT__;

const root = document.getElementById("root");
if (!root) throw new Error("WebUI root element is missing");

createRoot(root).render(
  <QueryClientProvider client={queryClient}>
    <App />
    <WorkspaceMenu />
  </QueryClientProvider>,
);
