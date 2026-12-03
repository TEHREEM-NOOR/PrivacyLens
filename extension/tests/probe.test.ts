/**
 * @vitest-environment jsdom
 * @vitest-environment-options {"url": "https://fixture.example/page"}
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { probePageMetadata } from "../src/inspection/probe";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("page probe", () => {
  it("returns resource-timing names and does not read cookies", () => {
    document.title = "Fixture title";
    const cookie = vi.fn(() => {
      throw new Error("cookie-read");
    });
    Object.defineProperty(document, "cookie", { configurable: true, get: cookie });
    vi.stubGlobal("performance", {
      getEntriesByType: (type: string) => {
        if (type !== "resource") {
          return [];
        }
        return [
          { name: "https://cdn.example/app.js" },
          { name: "" },
          { name: "https://fixture.example/app.js" },
          { name: 12 },
        ];
      },
    });

    const result = probePageMetadata();

    expect(cookie).not.toHaveBeenCalled();
    expect(result.pageTitle).toBe("Fixture title");
    expect(result.pageOrigin).toBe("https://fixture.example");
    expect(result.pageUrl).toContain("https://fixture.example/page");
    expect(result.resourceUrls).toEqual(["https://cdn.example/app.js", "https://fixture.example/app.js"]);
    expect(JSON.stringify(result)).not.toContain("cookie");
  });

  it("caps the number of resource names it returns", () => {
    const entries = Array.from({ length: 305 }, (_, index) => ({ name: `https://cdn.example/${index}.js` }));
    vi.stubGlobal("performance", {
      getEntriesByType: () => entries,
    });

    expect(probePageMetadata().resourceUrls).toHaveLength(300);
    expect(probePageMetadata().resourceUrls[0]).toBe("https://cdn.example/0.js");
  });
});
