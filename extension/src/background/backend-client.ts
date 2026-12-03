import { API_ORIGIN, assertApiOrigin } from "../shared/api-origin";
import type { SessionStore, TokenSession } from "./session-store";

export const LOGIN_REJECTED = "The email or password was not accepted.";
export const NETWORK_ERROR = "The PRIVACYLENS service could not be reached.";
export const SIGNED_OUT_SYNC =
  "Sign in before syncing a snapshot. This inspection stays on this device.";
export const CONSENT_DENIED =
  "Browser data sync is not allowed for this account. Grant it in PRIVACYLENS settings, then choose Sync Snapshot again. This inspection is still only on this device.";
export const SNAPSHOT_REJECTED = "The snapshot was rejected and was not stored.";
export const SNAPSHOT_UNAVAILABLE =
  "The PRIVACYLENS service could not store this inspection. It is still only on this device.";
export const HISTORY_UNAVAILABLE = "Saved snapshots could not be loaded.";

export interface PublicSession {
  authenticated: boolean;
  email: string | null;
}

export interface SnapshotSubmitInput {
  clientSnapshotId: string;
  pageUrl: string;
  pageTitle: string;
  inspectedAt: string;
  resourceUrls: string[];
}

export interface SyncSuccess {
  ok: true;
  status: "accepted" | "already_stored";
  snapshotId: string;
  pageOrigin: string;
  firstPartyResources: number;
  thirdPartyResources: number;
}

export interface SyncFailure {
  ok: false;
  code: "signed_out" | "consent_denied" | "rejected" | "network" | "unavailable";
  message: string;
}

export type SyncResult = SyncSuccess | SyncFailure;

export interface HistoryItem {
  snapshotId: string;
  pageTitle: string;
  pageOrigin: string;
  inspectedAt: string;
  firstPartyResources: number;
  thirdPartyResources: number;
}

export interface HistoryPage {
  ok: true;
  items: HistoryItem[];
  total: number;
  page: number;
  pageSize: number;
}

export interface StoredResource {
  origin: string;
  sanitizedUrl: string;
  party: "first_party" | "third_party";
}

export interface StoredSnapshot {
  ok: true;
  snapshotId: string;
  pageTitle: string;
  pageOrigin: string;
  inspectedAt: string;
  sanitizedPageUrl: string;
  firstPartyResources: number;
  thirdPartyResources: number;
  resources: StoredResource[];
}

export interface BackendFailure {
  ok: false;
  code: "signed_out" | "network" | "unavailable";
  message: string;
}

const RETRY_WINDOW_MS = 15_000;

export function snapshotRequestBody(input: SnapshotSubmitInput): {
  client_snapshot_id: string;
  page_url: string;
  page_title: string;
  inspected_at: string;
  resource_urls: string[];
} {
  return {
    client_snapshot_id: input.clientSnapshotId,
    page_url: input.pageUrl,
    page_title: input.pageTitle,
    inspected_at: input.inspectedAt,
    resource_urls: [...input.resourceUrls],
  };
}

export function createBackend(store: SessionStore, fetchImpl: typeof fetch, now: () => number = Date.now) {
  let refreshTask: Promise<TokenSession | null> | null = null;

  async function refresh(session: TokenSession): Promise<TokenSession | null> {
    if (!refreshTask) {
      refreshTask = refreshOnce(session).finally(() => {
        refreshTask = null;
      });
    }
    return refreshTask;
  }

  async function refreshOnce(session: TokenSession): Promise<TokenSession | null> {
    let response: Response;
    try {
      response = await fetchImpl(apiUrl("/api/v1/auth/refresh"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: session.refreshToken }),
      });
    } catch {
      await store.clear();
      return null;
    }
    if (!response.ok) {
      await store.clear();
      return null;
    }
    const next = sessionFromPayload(await readJson(response), now());
    if (!next) {
      await store.clear();
      return null;
    }
    await store.write(next);
    return next;
  }

  async function authorized(path: string, query: Record<string, string> | undefined, init: RequestInit): Promise<Response | "signed_out"> {
    let session = await store.read();
    if (!session) {
      return "signed_out";
    }
    if (session.expiresAt <= now() + RETRY_WINDOW_MS) {
      const renewed = await refresh(session);
      if (!renewed) {
        return "signed_out";
      }
      session = renewed;
    }
    const send = (accessToken: string) =>
      fetchImpl(apiUrl(path, query), {
        ...init,
        headers: {
          Accept: "application/json",
          ...(init.body ? { "Content-Type": "application/json" } : {}),
          Authorization: `Bearer ${accessToken}`,
        },
      });
    let response = await send(session.accessToken);
    if (response.status !== 401) {
      return response;
    }
    const renewed = await refresh(session);
    if (!renewed) {
      return "signed_out";
    }
    return send(renewed.accessToken);
  }

  return {
    async current(): Promise<PublicSession> {
      const session = await store.read();
      return { authenticated: session !== null, email: session?.email ?? null };
    },

    async login(email: string, password: string): Promise<{ ok: true; email: string } | { ok: false; message: string }> {
      let response: Response;
      try {
        response = await fetchImpl(apiUrl("/api/v1/auth/login"), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, password }),
        });
      } catch {
        return { ok: false, message: NETWORK_ERROR };
      }
      if (response.status === 401) {
        return { ok: false, message: LOGIN_REJECTED };
      }
      if (!response.ok) {
        return { ok: false, message: "Sign-in could not be completed." };
      }
      const session = sessionFromPayload(await readJson(response), now());
      if (!session) {
        return { ok: false, message: "Sign-in could not be completed." };
      }
      await store.write(session);
      return { ok: true, email: session.email };
    },

    async logout(): Promise<{ ok: true }> {
      const session = await store.read();
      if (session) {
        try {
          await fetchImpl(apiUrl("/api/v1/auth/logout"), {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${session.accessToken}`,
            },
            body: JSON.stringify({ refresh_token: session.refreshToken }),
          });
        } catch {
          // The local session is removed even when the revocation request cannot be completed.
        }
      }
      await store.clear();
      return { ok: true };
    },

    async sync(input: SnapshotSubmitInput): Promise<SyncResult> {
      const body = JSON.stringify(snapshotRequestBody(input));
      let response: Response | "signed_out";
      try {
        response = await authorized("/api/v1/extension/snapshots", undefined, { method: "POST", body });
      } catch {
        return { ok: false, code: "network", message: NETWORK_ERROR };
      }
      if (response === "signed_out") {
        return { ok: false, code: "signed_out", message: SIGNED_OUT_SYNC };
      }
      if (response.status === 403) {
        return { ok: false, code: "consent_denied", message: CONSENT_DENIED };
      }
      if (response.status === 422) {
        return { ok: false, code: "rejected", message: SNAPSHOT_REJECTED };
      }
      if (response.status !== 200 && response.status !== 201) {
        return { ok: false, code: "unavailable", message: SNAPSHOT_UNAVAILABLE };
      }
      const payload = await readJson(response);
      const parsed = parseSync(payload);
      if (!parsed) {
        return { ok: false, code: "unavailable", message: SNAPSHOT_UNAVAILABLE };
      }
      return parsed;
    },

    async list(page: number): Promise<HistoryPage | BackendFailure> {
      let response: Response | "signed_out";
      try {
        response = await authorized(
          "/api/v1/extension/snapshots",
          { page: String(page), page_size: "20" },
          { method: "GET" },
        );
      } catch {
        return { ok: false, code: "network", message: HISTORY_UNAVAILABLE };
      }
      if (response === "signed_out") {
        return { ok: false, code: "signed_out", message: "Sign in to view saved snapshots." };
      }
      if (!response.ok) {
        return { ok: false, code: "unavailable", message: HISTORY_UNAVAILABLE };
      }
      const parsed = parseHistory(await readJson(response));
      if (!parsed) {
        return { ok: false, code: "unavailable", message: HISTORY_UNAVAILABLE };
      }
      return parsed;
    },

    async detail(snapshotId: string): Promise<StoredSnapshot | BackendFailure> {
      let response: Response | "signed_out";
      try {
        response = await authorized(`/api/v1/extension/snapshots/${snapshotId}`, undefined, { method: "GET" });
      } catch {
        return { ok: false, code: "network", message: HISTORY_UNAVAILABLE };
      }
      if (response === "signed_out") {
        return { ok: false, code: "signed_out", message: "Sign in to view saved snapshots." };
      }
      if (response.status === 404) {
        return { ok: false, code: "unavailable", message: "That saved snapshot is not available." };
      }
      if (!response.ok) {
        return { ok: false, code: "unavailable", message: HISTORY_UNAVAILABLE };
      }
      const parsed = parseDetail(await readJson(response));
      if (!parsed) {
        return { ok: false, code: "unavailable", message: HISTORY_UNAVAILABLE };
      }
      return parsed;
    },
  };
}

export function apiUrl(path: string, query?: Record<string, string>): string {
  if (!path.startsWith("/api/v1/") || path.includes("?") || path.includes("#") || path.includes("\\")) {
    throw new Error("invalid_api_path");
  }
  const origin = assertApiOrigin(API_ORIGIN);
  const url = new URL(path, origin);
  if (url.origin !== origin || url.username || url.password) {
    throw new Error("invalid_api_origin");
  }
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      const normalized = key.toLowerCase();
      if (normalized.includes("token") || normalized.includes("password") || normalized.includes("secret")) {
        throw new Error("invalid_api_query");
      }
      url.searchParams.set(key, value);
    }
  }
  return url.toString();
}

function sessionFromPayload(payload: unknown, nowMs: number): TokenSession | null {
  if (!isRecord(payload)) {
    return null;
  }
  const user = payload.user;
  if (
    typeof payload.access_token !== "string" ||
    typeof payload.refresh_token !== "string" ||
    typeof payload.expires_in_seconds !== "number" ||
    !Number.isFinite(payload.expires_in_seconds) ||
    !isRecord(user) ||
    typeof user.email !== "string"
  ) {
    return null;
  }
  return {
    accessToken: payload.access_token,
    refreshToken: payload.refresh_token,
    email: user.email,
    expiresAt: nowMs + payload.expires_in_seconds * 1000,
  };
}

function parseSync(payload: unknown): SyncSuccess | null {
  if (!isRecord(payload) || !isRecord(payload.counts)) {
    return null;
  }
  if (
    (payload.status !== "accepted" && payload.status !== "already_stored") ||
    typeof payload.snapshot_id !== "string" ||
    typeof payload.page_origin !== "string" ||
    typeof payload.counts.first_party_resources !== "number" ||
    typeof payload.counts.third_party_resources !== "number"
  ) {
    return null;
  }
  return {
    ok: true,
    status: payload.status,
    snapshotId: payload.snapshot_id,
    pageOrigin: payload.page_origin,
    firstPartyResources: payload.counts.first_party_resources,
    thirdPartyResources: payload.counts.third_party_resources,
  };
}

function parseHistory(payload: unknown): HistoryPage | null {
  if (!isRecord(payload) || !Array.isArray(payload.items)) {
    return null;
  }
  if (typeof payload.total !== "number" || typeof payload.page !== "number" || typeof payload.page_size !== "number") {
    return null;
  }
  const items: HistoryItem[] = [];
  for (const item of payload.items) {
    if (!isRecord(item) || !isRecord(item) ) {
      return null;
    }
    if (
      typeof item.snapshot_id !== "string" ||
      typeof item.page_title !== "string" ||
      typeof item.page_origin !== "string" ||
      typeof item.inspected_at !== "string" ||
      typeof item.first_party_resources !== "number" ||
      typeof item.third_party_resources !== "number"
    ) {
      return null;
    }
    items.push({
      snapshotId: item.snapshot_id,
      pageTitle: item.page_title,
      pageOrigin: item.page_origin,
      inspectedAt: item.inspected_at,
      firstPartyResources: item.first_party_resources,
      thirdPartyResources: item.third_party_resources,
    });
  }
  return { ok: true, items, total: payload.total, page: payload.page, pageSize: payload.page_size };
}

function parseDetail(payload: unknown): StoredSnapshot | null {
  if (!isRecord(payload) || !isRecord(payload.counts) || !Array.isArray(payload.resources)) {
    return null;
  }
  if (
    typeof payload.snapshot_id !== "string" ||
    typeof payload.page_title !== "string" ||
    typeof payload.page_origin !== "string" ||
    typeof payload.inspected_at !== "string" ||
    typeof payload.sanitized_page_url !== "string" ||
    typeof payload.counts.first_party_resources !== "number" ||
    typeof payload.counts.third_party_resources !== "number"
  ) {
    return null;
  }
  const resources: StoredResource[] = [];
  for (const resource of payload.resources) {
    if (!isRecord(resource)) {
      return null;
    }
    if (
      typeof resource.origin !== "string" ||
      typeof resource.sanitized_url !== "string" ||
      (resource.party !== "first_party" && resource.party !== "third_party")
    ) {
      return null;
    }
    resources.push({
      origin: resource.origin,
      sanitizedUrl: resource.sanitized_url,
      party: resource.party,
    });
  }
  return {
    ok: true,
    snapshotId: payload.snapshot_id,
    pageTitle: payload.page_title,
    pageOrigin: payload.page_origin,
    inspectedAt: payload.inspected_at,
    sanitizedPageUrl: payload.sanitized_page_url,
    firstPartyResources: payload.counts.first_party_resources,
    thirdPartyResources: payload.counts.third_party_resources,
    resources,
  };
}

async function readJson(response: Response): Promise<unknown> {
  return response.json().catch(() => null);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
