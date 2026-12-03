import { describe, expect, it } from "vitest";
import { API_ORIGIN, DEVELOPMENT_API_ORIGIN, assertApiOrigin } from "../src/shared/api-origin";

describe("configured API origin", () => {
  it("uses the explicit local development origin", () => {
    expect(API_ORIGIN).toBe(DEVELOPMENT_API_ORIGIN);
    expect(assertApiOrigin(API_ORIGIN)).toBe("http://127.0.0.1:8000");
  });

  it("accepts one explicit HTTPS origin for a future deployment", () => {
    expect(assertApiOrigin("https://api.privacylens.invalid")).toBe("https://api.privacylens.invalid");
  });

  it("rejects wildcard hosts, credentials, paths, and other HTTP origins", () => {
    const rejected = [
      "http://localhost:8000",
      "http://127.0.0.1:8001",
      "http://example.invalid",
      "https://*.example.invalid",
      "https://user:secret@api.privacylens.invalid",
      "https://api.privacylens.invalid/v1",
      "https://api.privacylens.invalid?token=secret",
    ];
    for (const origin of rejected) {
      expect(() => assertApiOrigin(origin)).toThrow("invalid_api_origin");
    }
  });
});
