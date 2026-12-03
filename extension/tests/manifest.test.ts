import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { API_ORIGIN } from "../src/shared/api-origin";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

describe("manifest", () => {
  const manifest = JSON.parse(readFileSync(path.join(root, "manifest.json"), "utf8")) as {
    manifest_version: number;
    name: string;
    version: string;
    permissions?: string[];
    host_permissions?: string[];
    optional_permissions?: string[];
    optional_host_permissions?: string[];
    content_scripts?: unknown;
    background: { service_worker: string; type: string };
    action: { default_popup: string };
  };

  it("is a Manifest V3 extension with the popup and service worker", () => {
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.name).toBe("PRIVACYLENS");
    expect(manifest.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(manifest.background.service_worker).toBe("background/service-worker.js");
    expect(manifest.background.type).toBe("module");
    expect(manifest.action.default_popup).toBe("popup/index.html");
    expect(readFileSync(path.join(root, "src/popup/index.html"), "utf8")).toContain("Inspect Current Page");
    expect(readFileSync(path.join(root, "src/popup/index.html"), "utf8")).toContain("Sync Snapshot");
    expect(readFileSync(path.join(root, "src/background/service-worker.ts"), "utf8").length).toBeGreaterThan(0);
  });

  it("requests activeTab, scripting, session storage, and only the API origin", () => {
    expect(manifest.permissions).toEqual(["activeTab", "scripting", "storage"]);
    expect(manifest.host_permissions).toEqual([`${API_ORIGIN}/*`]);
    expect(manifest.optional_permissions).toBeUndefined();
    expect(manifest.optional_host_permissions).toBeUndefined();
    expect(manifest.content_scripts).toBeUndefined();

    const serialized = JSON.stringify(manifest);
    expect(serialized).not.toContain("<all_urls>");
    expect(serialized).not.toContain("*://*/*");
    expect(serialized).not.toContain("http://*/*");
    expect(serialized).not.toContain("https://*/*");
    expect(serialized).not.toContain("webRequest");
    expect(serialized).not.toContain("declarativeNetRequest");
    expect(serialized).not.toContain("cookies");
  });

  it("keeps page probes and the popup away from cookies, page storage, and direct fetches", () => {
    const probe = readFileSync(path.join(root, "src/inspection/probe.ts"), "utf8");
    const inspect = readFileSync(path.join(root, "src/inspection/inspect.ts"), "utf8");
    const popup = readFileSync(path.join(root, "src/popup/popup.ts"), "utf8");
    const worker = readFileSync(path.join(root, "src/background/service-worker.ts"), "utf8");
    const session = readFileSync(path.join(root, "src/background/session-store.ts"), "utf8");
    for (const source of [probe, inspect, popup, worker, session]) {
      expect(source).not.toContain("chrome.cookies");
      expect(source).not.toContain("document.cookie");
      expect(source).not.toContain("localStorage");
      expect(source).not.toContain("sessionStorage");
      expect(source).not.toContain("chrome.storage.local");
      expect(source).not.toContain("innerHTML");
      expect(source).not.toContain("<all_urls>");
    }
    expect(probe).not.toContain("fetch(");
    expect(popup).not.toContain("fetch(");
    expect(worker).not.toContain("fetch(");
    expect(session).toContain("chrome.storage.session");
    const inspectFunction = worker.slice(worker.indexOf("async function inspectActiveTab"));
    expect(inspectFunction).not.toContain("snapshots");
    expect(inspectFunction).not.toContain("SYNC_SNAPSHOT");
  });
});
