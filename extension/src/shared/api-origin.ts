/**
 * Development calls the local API. A deployed backend must be one explicit HTTPS origin.
 * The manifest host permission has to be this origin plus a path wildcard, and nothing else.
 */
export const DEVELOPMENT_API_ORIGIN = "http://127.0.0.1:8000";

export const API_ORIGIN = DEVELOPMENT_API_ORIGIN;

export function assertApiOrigin(origin: string): string {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    throw new Error("invalid_api_origin");
  }
  if (url.username || url.password || url.search || url.hash || (url.pathname !== "/" && url.pathname !== "")) {
    throw new Error("invalid_api_origin");
  }
  const normalized = url.origin;
  if (normalized !== origin || url.hostname.includes("*") || url.hostname.length === 0) {
    throw new Error("invalid_api_origin");
  }
  if (origin === DEVELOPMENT_API_ORIGIN) {
    return origin;
  }
  if (url.protocol !== "https:") {
    throw new Error("invalid_api_origin");
  }
  return origin;
}

assertApiOrigin(API_ORIGIN);
