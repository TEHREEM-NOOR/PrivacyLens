import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  classifyResourceOrigin,
  evaluatePageUrl,
  inspectionFromTab,
  isInspectionResult,
  OBSERVATION_DISCLAIMER,
  PAGE_MESSAGES,
  publicFailure,
  redactHttpUrl,
} from "../src/inspection/inspect";
import { isInspectActiveTabMessage, isTrustedExtensionSender } from "../src/shared/messages";
import type { InspectionResult } from "../src/shared/types";
import { viewForIdle, viewForInspecting, viewForResult } from "../src/popup/view";

const NOW = new Date("2026-12-03T05:16:00.000Z");
const SECRETS = [
  "SUPERSECRET",
  "s3cret",
  "cookie-jar-value",
  "request-body-secret",
  "page-text-secret",
  "stored-secret",
  "fixture-secret-value",
  "bearer-token-value",
];

function successProbe(resourceUrls: unknown[], pageUrl = "https://example.com/home") {
  return inspectionFromTab({
    tabUrl: pageUrl,
    tabTitle: "Example",
    now: NOW,
    probe: {
      pageUrl,
      pageTitle: "Probe title",
      pageOrigin: "https://evil.example",
      resourceUrls,
      cookie: "cookie-jar-value",
      password: "s3cret",
      body: "request-body-secret",
      requestBody: "request-body-secret",
      responseBody: "request-body-secret",
      innerText: "page-text-secret",
      localStorage: { token: "stored-secret" },
      value: "cookie-jar-value",
    },
  });
}

function asSuccess(result: InspectionResult) {
  expect(result.ok).toBe(true);
  if (!result.ok) {
    throw new Error(result.message);
  }
  return result.report;
}

function collectedText(value: unknown): string {
  return JSON.stringify(value);
}

describe("unsupported URL handling", () => {
  it.each([
    [undefined, PAGE_MESSAGES.noAddress],
    ["", PAGE_MESSAGES.noAddress],
    ["   ", PAGE_MESSAGES.noAddress],
    ["chrome://newtab/", PAGE_MESSAGES.browserPage],
    ["chrome-extension://abcdefghijklmnop/popup.html", PAGE_MESSAGES.browserPage],
    ["chrome-untrusted://new-tab-page/", PAGE_MESSAGES.browserPage],
    ["about:blank", PAGE_MESSAGES.browserPage],
    ["edge://settings", PAGE_MESSAGES.browserPage],
    ["devtools://devtools/bundled/inspector.html", PAGE_MESSAGES.browserPage],
    ["view-source:https://example.com/", PAGE_MESSAGES.browserPage],
    ["brave://settings", PAGE_MESSAGES.browserPage],
    ["file:///C:/Users/secret.txt", PAGE_MESSAGES.httpOnly],
    ["data:text/html,secret-data", PAGE_MESSAGES.httpOnly],
    ["blob:https://example.com/secret-blob", PAGE_MESSAGES.httpOnly],
    ["javascript:alert(1)", PAGE_MESSAGES.httpOnly],
    ["ftp://example.com/secret.txt", PAGE_MESSAGES.httpOnly],
    ["http://", PAGE_MESSAGES.unreadable],
    ["not a url", PAGE_MESSAGES.unreadable],
  ])("rejects %s", (raw, message) => {
    const result = evaluatePageUrl(raw);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("unsupported_page");
      expect(result.message).toBe(message);
      expect(result.message).not.toContain("secret");
    }
  });

  it("accepts http and https pages, including loopback", () => {
    expect(evaluatePageUrl("https://example.com/path")?.ok).toBe(true);
    const loopback = evaluatePageUrl("http://127.0.0.1:8080/fixture");
    expect(loopback).toMatchObject({ ok: true, origin: "http://127.0.0.1:8080" });
    expect(evaluatePageUrl("http://localhost/a")).toMatchObject({ ok: true, origin: "http://localhost" });
  });

  it("does not keep userinfo from an otherwise supported page URL", () => {
    const result = evaluatePageUrl("https://user:s3cret@example.com/home");
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.origin).toBe("https://example.com");
      expect(result.displayUrl).toBe("https://example.com/home");
      expect(result.displayUrl).not.toContain("s3cret");
    }
  });
});

describe("origin classification", () => {
  it("compares scheme, host, and port", () => {
    expect(classifyResourceOrigin("https://example.com/a", "https://example.com/b")).toBe("first_party");
    expect(classifyResourceOrigin("https://example.com/a", "https://example.com:443/b")).toBe("first_party");
    expect(classifyResourceOrigin("https://Example.com/A", "https://example.com/a")).toBe("first_party");
    expect(classifyResourceOrigin("https://example.com/a", "https://cdn.example.com/lib.js")).toBe("third_party");
    expect(classifyResourceOrigin("https://example.com/a", "https://www.example.com/a")).toBe("third_party");
    expect(classifyResourceOrigin("https://example.com/a", "http://example.com/a")).toBe("third_party");
    expect(classifyResourceOrigin("https://example.com/a", "https://example.com:8443/a")).toBe("third_party");
    expect(classifyResourceOrigin("http://127.0.0.1:8765/page", "http://127.0.0.1:8766/third.js")).toBe(
      "third_party",
    );
    expect(classifyResourceOrigin("http://127.0.0.1:8765/page", "http://localhost:8765/third.js")).toBe(
      "third_party",
    );
    expect(classifyResourceOrigin("http://[::1]:8080/a", "http://[::1]:8080/b")).toBe("first_party");
  });

  it("returns unknown for addresses that are not http(s)", () => {
    expect(classifyResourceOrigin("notaurl", "https://example.com/a")).toBe("unknown");
    expect(classifyResourceOrigin("https://example.com/a", "data:text/plain,hi")).toBe("unknown");
    expect(classifyResourceOrigin("", "")).toBe("unknown");
  });
});

describe("inspection report", () => {
  it("classifies first-party and third-party resources and lists third-party origins once", () => {
    const report = asSuccess(
      successProbe([
        "https://example.com/app.js",
        "https://cdn.example/lib.js",
        "https://ads.example/pixel.gif",
        "https://cdn.example/other.js",
      ]),
    );

    expect(report.kind).toBe("browser_observed_metadata");
    expect(report.disclaimer).toBe(OBSERVATION_DISCLAIMER);
    expect(report.page).toEqual({
      url: "https://example.com/home",
      title: "Example",
      origin: "https://example.com",
    });
    expect(report.inspectedAt).toBe("2026-12-03T05:16:00.000Z");
    expect(report.counts).toEqual({
      firstPartyResources: 1,
      thirdPartyResources: 3,
      omittedResources: 0,
    });
    expect(report.thirdPartyOrigins).toEqual(["https://ads.example", "https://cdn.example"]);
    expect(report.page.origin).toBe("https://example.com");
    expect(report.resources.map((resource) => resource.party)).toEqual([
      "first_party",
      "third_party",
      "third_party",
      "third_party",
    ]);
  });

  it("keeps one copy of the same resource URL", () => {
    const report = asSuccess(
      successProbe([
        "https://cdn.example/lib.js",
        "https://cdn.example/lib.js",
        "https://cdn.example/lib.js#fragment-secret",
        "https://CDN.example/lib.js",
        "https://example.com/app.js?id=1",
        "https://example.com/app.js?id=1#again",
        "https://example.com/app.js?id=2",
      ]),
    );

    expect(report.resources.map((resource) => resource.url)).toEqual([
      "https://cdn.example/lib.js",
      "https://example.com/app.js?id=1",
      "https://example.com/app.js?id=2",
    ]);
    expect(report.counts).toEqual({
      firstPartyResources: 2,
      thirdPartyResources: 1,
      omittedResources: 0,
    });
    expect(collectedText(report)).not.toContain("fragment-secret");
  });

  it("collapses resources that differ only by a redacted secret", () => {
    const report = asSuccess(
      successProbe([
        "https://ads.example/pixel?token=SUPERSECRET&id=1",
        "https://ads.example/pixel?token=fixture-secret-value&id=1",
      ]),
    );

    expect(report.resources).toEqual([
      {
        url: "https://ads.example/pixel?token=REDACTED&id=1",
        origin: "https://ads.example",
        party: "third_party",
      },
    ]);
    expect(report.counts.thirdPartyResources).toBe(1);
  });

  it("returns an empty observation when the page exposed no resource URLs", () => {
    const report = asSuccess(successProbe([]));
    expect(report.counts).toEqual({
      firstPartyResources: 0,
      thirdPartyResources: 0,
      omittedResources: 0,
    });
    expect(report.thirdPartyOrigins).toEqual([]);
    expect(report.resources).toEqual([]);
    expect(report.page.title).toBe("Example");
    expect(report.disclaimer).toContain("not a complete privacy assessment");
  });

  it("omits non-http resources instead of labeling them third-party", () => {
    const report = asSuccess(
      successProbe([
        "data:text/plain,secret-data",
        "blob:https://example.com/secret-blob",
        "not a url",
        12,
        "",
        "https://example.com/app.js",
      ]),
    );
    expect(report.resources.map((resource) => resource.url)).toEqual(["https://example.com/app.js"]);
    expect(report.counts).toEqual({
      firstPartyResources: 1,
      thirdPartyResources: 0,
      omittedResources: 5,
    });
    expect(collectedText(report)).not.toContain("secret-data");
    expect(collectedText(report)).not.toContain("secret-blob");
  });
});

describe("sensitive-data exclusion", () => {
  it("drops secrets, extra fields, and userinfo from the report", () => {
    const result = inspectionFromTab({
      tabUrl: "https://user:s3cret@example.com/home?password=s3cret&id=1#access_token=SUPERSECRET",
      tabTitle: "Hello\u0000World",
      now: NOW,
      probe: {
        pageUrl: "https://example.com/home",
        pageTitle: "page-text-secret",
        resourceUrls: [
          "https://cdn.example/app.js?token=SUPERSECRET&id=7",
          "https://cdn.example/jwt.js?q=eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1c2VyIn0.signatureok",
          "https://cdn.example/long.js?q=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV",
          "https://user:s3cret@cdn.example/auth.js",
        ],
        cookie: "cookie-jar-value",
        cookies: "cookie-jar-value",
        password: "s3cret",
        body: "request-body-secret",
        headers: { authorization: "Bearer bearer-token-value" },
        localStorage: { token: "stored-secret" },
        sessionStorage: { token: "stored-secret" },
        innerText: "page-text-secret",
      },
    });
    const report = asSuccess(result);
    const serialized = collectedText(report);
    for (const secret of SECRETS) {
      expect(serialized).not.toContain(secret);
    }
    expect(serialized).not.toContain("signatureok");
    expect(serialized).not.toContain("abcdefghijklmnopqrstuvwxyz");
    expect(report.page.title).toBe("Hello World");
    expect(report.page.url).toBe("https://example.com/home?password=REDACTED&id=1");
    expect(report.resources.map((resource) => resource.url)).toEqual([
      "https://cdn.example/app.js?token=REDACTED&id=7",
      "https://cdn.example/jwt.js?q=REDACTED",
      "https://cdn.example/long.js?q=REDACTED",
      "https://cdn.example/auth.js",
    ]);

    const keys: string[] = [];
    const walk = (value: unknown): void => {
      if (Array.isArray(value)) {
        value.forEach(walk);
        return;
      }
      if (value && typeof value === "object") {
        for (const [key, nested] of Object.entries(value)) {
          keys.push(key);
          walk(nested);
        }
      }
    };
    walk(report);
    for (const key of ["cookie", "cookies", "password", "body", "headers", "authorization", "localStorage", "sessionStorage", "innerText", "value"]) {
      expect(keys).not.toContain(key);
    }
  });

  it("ignores a probe field that pretends the page origin is a third party", () => {
    const report = asSuccess(successProbe(["https://evil.example/a.js"]));
    expect(report.page.origin).toBe("https://example.com");
    expect(report.thirdPartyOrigins).toEqual(["https://evil.example"]);
  });

  it("keeps the probe source limited to address, title, and resource names", () => {
    const source = readFileSync(
      path.join(path.dirname(fileURLToPath(import.meta.url)), "../src/inspection/probe.ts"),
      "utf8",
    );
    expect(source).not.toContain("document.cookie");
    expect(source).not.toContain("localStorage");
    expect(source).not.toContain("sessionStorage");
    expect(source).not.toContain("innerText");
    expect(source).not.toContain("innerHTML");
    expect(source).not.toContain("textContent");
    expect(source).not.toContain("querySelector");
    expect(source).not.toContain("XMLHttpRequest");
    expect(source).not.toContain("fetch(");
    expect(source).not.toContain("indexedDB");
  });
});

describe("error handling", () => {
  it("does not treat a failed or mismatched probe as an empty success", () => {
    const cases = [
      undefined,
      null,
      [],
      { resourceUrls: [] },
      { pageUrl: "https://example.com/home", resourceUrls: "https://example.com/app.js" },
      { pageUrl: "https://evil.example/other", pageTitle: "Other", resourceUrls: [] },
    ];
    for (const probe of cases) {
      const result = inspectionFromTab({
        tabUrl: "https://example.com/home",
        tabTitle: "Example",
        probe,
        now: NOW,
      });
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.code).toBe("inspection_error");
        expect(result.message).not.toContain("evil.example");
        expect(result.message).not.toContain("SUPERSECRET");
      }
    }
  });

  it("replaces exception text that contains a credential", () => {
    const result = publicFailure(new Error("Failed Bearer bearer-token-value ?token=SUPERSECRET"));
    expect(result).toEqual({ ok: false, code: "inspection_error", message: PAGE_MESSAGES.failed });
    expect(collectedText(result)).not.toContain("bearer-token-value");
    expect(collectedText(result)).not.toContain("SUPERSECRET");
  });

  it("maps a browser scripting refusal to the unsupported-page message", () => {
    const result = publicFailure(new Error("Cannot access contents of the page. Extension manifest must request permission."));
    expect(result).toEqual({ ok: false, code: "unsupported_page", message: PAGE_MESSAGES.browserPage });
  });

  it("redacts an overlong resource URL instead of keeping a sliced secret", () => {
    expect(redactHttpUrl(`https://cdn.example/q?token=${"a".repeat(5000)}`)).toBeNull();
  });

  it("accepts only the extension's own inspection message", () => {
    expect(isInspectActiveTabMessage({ type: "INSPECT_ACTIVE_TAB" })).toBe(true);
    expect(isInspectActiveTabMessage({ type: "INSPECT_ACTIVE_TAB", url: "https://example.com" })).toBe(false);
    expect(isInspectActiveTabMessage({ type: "OTHER" })).toBe(false);
    expect(
      isTrustedExtensionSender(
        { id: "ext", url: "chrome-extension://ext/popup/index.html" },
        "ext",
      ),
    ).toBe(true);
    expect(isTrustedExtensionSender({ id: "ext", url: "https://example.com" }, "ext")).toBe(false);
    expect(isTrustedExtensionSender({ id: "other", url: "chrome-extension://other/popup.html" }, "ext")).toBe(false);
  });
});

describe("popup view", () => {
  it("shows no counts before an inspection, during it, or after a failure", () => {
    expect(viewForIdle().report).toBeNull();
    expect(viewForInspecting().report).toBeNull();
    const unsupported = viewForResult(evaluatePageUrl("chrome://newtab/"));
    expect(unsupported.state).toBe("unsupported");
    expect(unsupported.report).toBeNull();
    const failed = viewForResult(publicFailure(new Error("token=SUPERSECRET")));
    expect(failed.state).toBe("error");
    expect(failed.report).toBeNull();
    expect(failed.status).not.toContain("SUPERSECRET");
  });

  it("renders counts from the inspection result rather than a fixed number", () => {
    const withResources = viewForResult(successProbe(["https://example.com/app.js", "https://cdn.example/lib.js"]));
    const empty = viewForResult(successProbe([]));
    expect(withResources.report?.counts).toEqual({
      firstPartyResources: 1,
      thirdPartyResources: 1,
      omittedResources: 0,
    });
    expect(empty.report?.counts.thirdPartyResources).toBe(0);
    expect(withResources.report?.counts.thirdPartyResources).not.toBe(empty.report?.counts.thirdPartyResources);
  });

  it("rejects a report whose counts do not match its resource list", () => {
    const report = asSuccess(successProbe(["https://cdn.example/lib.js"]));
    const inconsistent = {
      ok: true,
      report: {
        ...report,
        counts: { ...report.counts, thirdPartyResources: 9 },
      },
    };
    expect(isInspectionResult(inconsistent)).toBe(false);
    expect(viewForResult(inconsistent)).toMatchObject({ state: "error", report: null });
  });
});
