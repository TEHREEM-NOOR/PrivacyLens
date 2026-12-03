import type { InspectionReport, InspectionResult, Party, ResourceObservation } from "../shared/types";

export const OBSERVATION_DISCLAIMER =
  "Browser-observed metadata from this inspection. This is not a complete privacy assessment. A third-party origin means the page exposed a resource from another origin in the resource timing buffer. It does not prove tracking or personal-data sharing.";

export const PAGE_MESSAGES = {
  noAddress: "The active tab address is not available. Open an http or https page, click the toolbar action, and try again.",
  unreadable: "This address could not be read as an http or https page.",
  browserPage: "This page is part of the browser and cannot be inspected.",
  httpOnly: "Only http and https pages can be inspected.",
  unexpected: "The page inspection returned an unexpected result.",
  pageChanged: "The page changed before the inspection finished. Stay on the page and try again.",
  noActiveTab: "No active tab was found.",
  failed: "The inspection did not complete. Stay on this page and try again.",
} as const;

const BROWSER_PROTOCOLS = new Set([
  "about:",
  "brave:",
  "chrome-extension:",
  "chrome-untrusted:",
  "chrome:",
  "devtools:",
  "edge:",
  "opera:",
  "view-source:",
  "vivaldi:",
]);

const SENSITIVE_QUERY_NAMES = new Set([
  "access_token",
  "api_key",
  "apikey",
  "auth",
  "auth_token",
  "authorization",
  "client_secret",
  "code",
  "cookie",
  "credential",
  "credentials",
  "csrf",
  "csrf_token",
  "email",
  "id_token",
  "jsessionid",
  "jwt",
  "key",
  "nonce",
  "password",
  "passwd",
  "phone",
  "phpsessid",
  "pwd",
  "refresh_token",
  "secret",
  "session",
  "session_id",
  "session_token",
  "sessionid",
  "sid",
  "sig",
  "signature",
  "ssn",
  "token",
  "xsrf",
  "xsrf_token",
]);

const SENSITIVE_QUERY_NAME =
  /(^|_)(token|secret|password|passwd|pwd|sessionid|session|credential|credentials|apikey|api_key|authorization|authentication|auth|jwt|signature|sig|cookie|csrf|xsrf|email|phone|ssn|nonce|bearer)($|_)/;

const JWT_VALUE = /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/;
const TOKEN_ALPHABET = /^[A-Za-z0-9._~+/=-]+$/;

const MAX_SCANNED_RESOURCES = 1000;
const MAX_KEPT_RESOURCES = 300;
const MAX_URL_LENGTH = 2048;
const MAX_TITLE_LENGTH = 200;

export interface SupportedPage {
  ok: true;
  origin: string;
  displayUrl: string;
}

export interface UnsupportedPage {
  ok: false;
  code: "unsupported_page";
  message: string;
}

export function evaluatePageUrl(raw: string | undefined): SupportedPage | UnsupportedPage {
  if (typeof raw !== "string" || raw.trim() === "") {
    return { ok: false, code: "unsupported_page", message: PAGE_MESSAGES.noAddress };
  }

  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return { ok: false, code: "unsupported_page", message: PAGE_MESSAGES.unreadable };
  }

  if (BROWSER_PROTOCOLS.has(parsed.protocol)) {
    return { ok: false, code: "unsupported_page", message: PAGE_MESSAGES.browserPage };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, code: "unsupported_page", message: PAGE_MESSAGES.httpOnly };
  }
  if (!parsed.hostname) {
    return { ok: false, code: "unsupported_page", message: PAGE_MESSAGES.unreadable };
  }

  const displayUrl = redactHttpUrl(parsed.toString());
  if (!displayUrl) {
    return { ok: false, code: "unsupported_page", message: PAGE_MESSAGES.unreadable };
  }
  return { ok: true, origin: new URL(displayUrl).origin, displayUrl };
}

export function classifyResourceOrigin(pageUrl: string, resourceUrl: string): Party | "unknown" {
  const pageOrigin = httpOrigin(pageUrl);
  const resourceOrigin = httpOrigin(resourceUrl);
  if (!pageOrigin || !resourceOrigin) {
    return "unknown";
  }
  return pageOrigin === resourceOrigin ? "first_party" : "third_party";
}

export function redactHttpUrl(raw: string): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const candidate = raw.trim();
  if (!candidate || candidate.length > 4096) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !parsed.hostname) {
    return null;
  }

  parsed.username = "";
  parsed.password = "";
  parsed.hash = "";

  const redacted = new URLSearchParams();
  for (const [name, value] of parsed.searchParams) {
    const safeName = name.replace(/[\r\n]/g, "").slice(0, 128);
    if (isSensitiveQueryName(safeName) || isSensitiveQueryValue(value)) {
      redacted.append(safeName, "REDACTED");
    } else {
      redacted.append(safeName, value.slice(0, 256));
    }
  }
  const query = redacted.toString();
  parsed.search = query ? `?${query}` : "";

  const result = parsed.toString();
  if (result.length > MAX_URL_LENGTH) {
    return null;
  }
  return result;
}

export function publicFailure(error: unknown): InspectionResult {
  const text = error instanceof Error ? error.message : typeof error === "string" ? error : "";
  if (/cannot access|cannot be scripted|extensions gallery|cannot script/i.test(text)) {
    return { ok: false, code: "unsupported_page", message: PAGE_MESSAGES.browserPage };
  }
  return { ok: false, code: "inspection_error", message: PAGE_MESSAGES.failed };
}

export function inspectionFromTab(input: {
  tabUrl: string | undefined;
  tabTitle?: string | undefined;
  probe: unknown;
  now?: Date;
}): InspectionResult {
  const guard = evaluatePageUrl(input.tabUrl);
  if (!guard.ok) {
    return guard;
  }

  const parsed = readProbe(input.probe);
  if (!parsed.ok) {
    return { ok: false, code: "inspection_error", message: parsed.message };
  }

  const probeOrigin = httpOrigin(parsed.pageUrl);
  if (!probeOrigin || probeOrigin !== guard.origin) {
    return { ok: false, code: "inspection_error", message: PAGE_MESSAGES.pageChanged };
  }

  const collected = collectResources(guard.origin, parsed.resourceUrls);
  const title = sanitizeTitle(input.tabTitle) || sanitizeTitle(parsed.pageTitle) || "Untitled page";
  const now = input.now ?? new Date();

  return {
    ok: true,
    report: {
      kind: "browser_observed_metadata",
      disclaimer: OBSERVATION_DISCLAIMER,
      inspectedAt: now.toISOString(),
      page: {
        url: guard.displayUrl,
        title,
        origin: guard.origin,
      },
      counts: collected.counts,
      thirdPartyOrigins: collected.thirdPartyOrigins,
      resources: collected.resources,
    },
  };
}

export function isInspectionResult(value: unknown): value is InspectionResult {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const record = value as { ok?: unknown; code?: unknown; message?: unknown; report?: unknown };
  if (record.ok === false) {
    return (
      (record.code === "unsupported_page" || record.code === "inspection_error") &&
      typeof record.message === "string" &&
      record.message.length > 0 &&
      record.message.length <= 300
    );
  }
  if (record.ok !== true) {
    return false;
  }
  return isRenderableReport(record.report);
}

function isRenderableReport(value: unknown): value is InspectionReport {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const report = value as InspectionReport;
  if (report.kind !== "browser_observed_metadata" || report.disclaimer !== OBSERVATION_DISCLAIMER) {
    return false;
  }
  if (typeof report.inspectedAt !== "string" || Number.isNaN(Date.parse(report.inspectedAt))) {
    return false;
  }
  if (
    !report.page ||
    typeof report.page.url !== "string" ||
    typeof report.page.title !== "string" ||
    typeof report.page.origin !== "string"
  ) {
    return false;
  }
  if (
    !report.counts ||
    !isCount(report.counts.firstPartyResources) ||
    !isCount(report.counts.thirdPartyResources) ||
    !isCount(report.counts.omittedResources)
  ) {
    return false;
  }
  if (!Array.isArray(report.resources) || !Array.isArray(report.thirdPartyOrigins)) {
    return false;
  }

  const origins = new Set<string>();
  let first = 0;
  let third = 0;
  for (const resource of report.resources) {
    if (!resource || (resource.party !== "first_party" && resource.party !== "third_party")) {
      return false;
    }
    if (typeof resource.url !== "string" || typeof resource.origin !== "string") {
      return false;
    }
    if (resource.party === "first_party") {
      first += 1;
    } else {
      third += 1;
      origins.add(resource.origin);
    }
  }
  if (first !== report.counts.firstPartyResources || third !== report.counts.thirdPartyResources) {
    return false;
  }
  if (report.thirdPartyOrigins.length !== origins.size) {
    return false;
  }
  return report.thirdPartyOrigins.every((origin) => origins.has(origin));
}

function collectResources(pageOrigin: string, resourceUrls: unknown[]): {
  resources: ResourceObservation[];
  thirdPartyOrigins: string[];
  counts: InspectionReport["counts"];
} {
  const scanned = resourceUrls.slice(0, MAX_SCANNED_RESOURCES);
  let omitted = resourceUrls.length - scanned.length;
  const seen = new Set<string>();
  const resources: ResourceObservation[] = [];

  for (const raw of scanned) {
    if (typeof raw !== "string") {
      omitted += 1;
      continue;
    }
    const redacted = redactHttpUrl(raw);
    if (!redacted) {
      omitted += 1;
      continue;
    }
    if (seen.has(redacted)) {
      continue;
    }
    if (resources.length >= MAX_KEPT_RESOURCES) {
      omitted += 1;
      continue;
    }
    seen.add(redacted);
    const origin = new URL(redacted).origin;
    const party: Party = origin === pageOrigin ? "first_party" : "third_party";
    resources.push({ url: redacted, origin, party });
  }

  const thirdPartyOrigins = [
    ...new Set(resources.filter((resource) => resource.party === "third_party").map((resource) => resource.origin)),
  ].sort((left, right) => left.localeCompare(right));

  return {
    resources,
    thirdPartyOrigins,
    counts: {
      firstPartyResources: resources.filter((resource) => resource.party === "first_party").length,
      thirdPartyResources: resources.filter((resource) => resource.party === "third_party").length,
      omittedResources: omitted,
    },
  };
}

function readProbe(
  value: unknown,
): { ok: true; pageUrl: string; pageTitle: string; resourceUrls: unknown[] } | { ok: false; message: string } {
  if (typeof value !== "object" || value === null) {
    return { ok: false, message: PAGE_MESSAGES.unexpected };
  }
  const record = value as Record<string, unknown>;
  if (typeof record.pageUrl !== "string" || record.pageUrl.length === 0 || record.pageUrl.length > 4096) {
    return { ok: false, message: PAGE_MESSAGES.unexpected };
  }
  if (!Array.isArray(record.resourceUrls)) {
    return { ok: false, message: PAGE_MESSAGES.unexpected };
  }
  const pageTitle = typeof record.pageTitle === "string" ? record.pageTitle : "";
  return { ok: true, pageUrl: record.pageUrl, pageTitle, resourceUrls: record.resourceUrls };
}

function sanitizeTitle(value: string | undefined): string {
  if (typeof value !== "string") {
    return "";
  }
  return value
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, MAX_TITLE_LENGTH);
}

function httpOrigin(raw: string): string | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 4096) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !parsed.hostname) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

function isSensitiveQueryName(name: string): boolean {
  const normalized = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, "_")
    .replace(/^_+|_+$/g, "");
  if (!normalized) {
    return false;
  }
  return SENSITIVE_QUERY_NAMES.has(normalized) || SENSITIVE_QUERY_NAME.test(normalized);
}

function isSensitiveQueryValue(value: string): boolean {
  const stripped = value.trim();
  if (!stripped) {
    return false;
  }
  if (JWT_VALUE.test(stripped) || stripped.toLowerCase().startsWith("bearer ")) {
    return true;
  }
  return stripped.length >= 48 && TOKEN_ALPHABET.test(stripped);
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 20000;
}
