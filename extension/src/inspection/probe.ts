import type { PageProbeResult } from "../shared/types";

/**
 * Page probe injected by chrome.scripting.
 * Limits stay inside the function so Chrome's serialized copy does not depend on the bundle.
 * It reads the document address, the document title, and resource-timing URLs only.
 */
export function probePageMetadata(): PageProbeResult {
  const resourceUrls: string[] = [];
  const entries = performance.getEntriesByType("resource");
  const total = entries.length;
  const limit = total < 300 ? total : 300;
  for (let index = 0; index < limit; index += 1) {
    const entry = entries[index];
    const name = entry ? entry.name : "";
    if (typeof name === "string" && name.length > 0) {
      resourceUrls.push(name.length > 2048 ? name.slice(0, 2048) : name);
    }
  }

  const title = document.title || "";
  const href = location.href || "";
  return {
    pageUrl: href.length > 4096 ? href.slice(0, 4096) : href,
    pageTitle: title.length > 200 ? title.slice(0, 200) : title,
    pageOrigin: location.origin || "",
    resourceUrls,
  };
}
