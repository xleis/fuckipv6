import brandMark from "../../crates/client/assets/icons/brand-mark.svg?inline";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { initAppearance } from "./appearance";
import "./styles.css";
import "./workspace.css";

initAppearance();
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
  </QueryClientProvider>,
);
