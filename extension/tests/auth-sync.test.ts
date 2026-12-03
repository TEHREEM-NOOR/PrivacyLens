import { describe, expect, it } from "vitest";
import {
  CONSENT_DENIED,
  LOGIN_REJECTED,
  createBackend,
  snapshotRequestBody,
} from "../src/background/backend-client";
import type { SessionStore, TokenSession } from "../src/background/session-store";
import { syncPanel } from "../src/popup/view";

const CLIENT_ID = "6f1c0c3e-1b4a-4c2d-9a55-0a6e5c2b9f10";

function memoryStore(): SessionStore & { current: TokenSession | null } {
  const store: SessionStore & { current: TokenSession | null } = {
    current: null,
    async read() {
      return store.current;
    },
    async write(session) {
      store.current = session;
    },
    async clear() {
      store.current = null;
    },
  };
  return store;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function tokenBody(access = "access-secret", refresh = "refresh-secret") {
  return {
    access_token: access,
    refresh_token: refresh,
    token_type: "bearer",
    expires_in_seconds: 1800,
    user: { email: "analyst@example.com" },
  };
}

describe("extension authentication and explicit sync", () => {
  it("stores a successful login in the session store and does not return the tokens", async () => {
    const store = memoryStore();
    const calls: Array<{ url: string; body: string }> = [];
    const backend = createBackend(store, async (url, init) => {
      calls.push({ url: String(url), body: String(init?.body ?? "") });
      return jsonResponse(200, tokenBody());
    });

    const result = await backend.login("analyst@example.com", "CorrectPass123");
    expect(result).toEqual({ ok: true, email: "analyst@example.com" });
    expect(JSON.stringify(result)).not.toContain("access-secret");
    expect(JSON.stringify(result)).not.toContain("refresh-secret");
    expect(store.current?.accessToken).toBe("access-secret");
    expect(store.current?.refreshToken).toBe("refresh-secret");
    expect(calls[0]?.url).toBe("http://127.0.0.1:8000/api/v1/auth/login");
    expect(calls[0]?.url).not.toContain("CorrectPass123");
    expect(calls[0]?.body).toContain("CorrectPass123");
  });

  it("reports invalid credentials without storing a session", async () => {
    const store = memoryStore();
    const backend = createBackend(store, async () => jsonResponse(401, { error: { message: "Invalid email or password." } }));
    const result = await backend.login("analyst@example.com", "wrong");
    expect(result).toEqual({ ok: false, message: LOGIN_REJECTED });
    expect(store.current).toBeNull();
  });

  it("revokes the session on logout and still clears tokens when revocation fails", async () => {
    const store = memoryStore();
    store.current = {
      accessToken: "access-secret",
      refreshToken: "refresh-secret",
      email: "analyst@example.com",
      expiresAt: Date.now() + 60_000,
    };
    const urls: string[] = [];
    const backend = createBackend(store, async (url, init) => {
      urls.push(String(url));
      expect(String(init?.body)).toContain("refresh-secret");
      expect(String(url)).not.toContain("refresh-secret");
      expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer access-secret");
      throw new Error("offline");
    });
    expect(await backend.logout()).toEqual({ ok: true });
    expect(urls).toEqual(["http://127.0.0.1:8000/api/v1/auth/logout"]);
    expect(store.current).toBeNull();
  });

  it("refreshes an expired access token once and retries the same snapshot body", async () => {
    const store = memoryStore();
    const now = 1_700_000_000_000;
    store.current = {
      accessToken: "expired-access",
      refreshToken: "refresh-secret",
      email: "analyst@example.com",
      expiresAt: now + 60 * 60 * 1000,
    };
    const posts: string[] = [];
    const backend = createBackend(
      store,
      async (url, init) => {
        const address = String(url);
        if (address.endsWith("/auth/refresh")) {
          return jsonResponse(200, tokenBody("new-access", "new-refresh"));
        }
        posts.push(String(init?.body));
        const authorization = (init?.headers as Record<string, string>).Authorization;
        if (authorization === "Bearer expired-access") {
          return jsonResponse(401, { error: { message: "expired" } });
        }
        return jsonResponse(201, acceptedBody());
      },
      () => now,
    );

    const result = await backend.sync(sampleInput());
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.status).toBe("accepted");
    }
    expect(posts).toHaveLength(2);
    expect(posts[0]).toBe(posts[1]);
    expect(posts[0]).toContain(CLIENT_ID);
    expect(store.current?.accessToken).toBe("new-access");
  });

  it("does not call the API when sync is requested without a session", async () => {
    const store = memoryStore();
    let calls = 0;
    const backend = createBackend(store, async () => {
      calls += 1;
      return jsonResponse(500, {});
    });
    const result = await backend.sync(sampleInput());
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("signed_out");
    }
    expect(calls).toBe(0);
  });

  it("shows consent denial without a second submission", async () => {
    const store = signedInStore();
    let posts = 0;
    const backend = createBackend(store, async () => {
      posts += 1;
      return jsonResponse(403, { error: { message: "Browser data sync is not allowed." } });
    });
    const result = await backend.sync(sampleInput());
    expect(result).toMatchObject({ ok: false, code: "consent_denied", message: CONSENT_DENIED });
    expect(posts).toBe(1);
    expect(store.current).not.toBeNull();
  });

  it("treats an idempotent replay as already stored", async () => {
    const store = signedInStore();
    const backend = createBackend(store, async () =>
      jsonResponse(200, { ...acceptedBody(), status: "already_stored" }),
    );
    const result = await backend.sync(sampleInput());
    expect(result).toMatchObject({ ok: true, status: "already_stored", snapshotId: "b7e1c2a0-5d44-4f1a-8c3e-91a0d6e2c111" });
  });

  it("does not retry a snapshot when the network fails", async () => {
    const store = signedInStore();
    let posts = 0;
    const backend = createBackend(store, async () => {
      posts += 1;
      throw new Error("offline");
    });
    const result = await backend.sync(sampleInput());
    expect(result).toMatchObject({ ok: false, code: "network" });
    expect(posts).toBe(1);
  });

  it("loads only the returned history page", async () => {
    const store = signedInStore();
    const urls: string[] = [];
    const backend = createBackend(store, async (url) => {
      urls.push(String(url));
      return jsonResponse(200, {
        items: [
          {
            snapshot_id: "b7e1c2a0-5d44-4f1a-8c3e-91a0d6e2c111",
            page_title: "Local",
            page_origin: "http://127.0.0.1:8765",
            inspected_at: "2026-12-03T10:15:00Z",
            first_party_resources: 1,
            third_party_resources: 2,
          },
        ],
        total: 3,
        page: 2,
        page_size: 20,
      });
    });
    const page = await backend.list(2);
    expect(page).toMatchObject({
      ok: true,
      total: 3,
      page: 2,
      items: [{ pageTitle: "Local", firstPartyResources: 1, thirdPartyResources: 2 }],
    });
    expect(urls[0]).toBe("http://127.0.0.1:8000/api/v1/extension/snapshots?page=2&page_size=20");
    expect(urls[0]).not.toContain("access-secret");
  });

  it("sends only the M3-T03 snapshot fields", () => {
    expect(Object.keys(snapshotRequestBody(sampleInput())).sort()).toEqual([
      "client_snapshot_id",
      "inspected_at",
      "page_title",
      "page_url",
      "resource_urls",
    ]);
  });

  it("does not offer sync before an inspection and does not sync just because a report exists", () => {
    expect(syncPanel({ hasReport: false, authenticated: true, phase: "idle", message: "" })).toBeNull();
    const panel = syncPanel({ hasReport: true, authenticated: true, phase: "idle", message: "" });
    expect(panel?.showButton).toBe(true);
    expect(panel?.explanation).toContain("Nothing is uploaded until you click Sync Snapshot");
    expect(syncPanel({ hasReport: true, authenticated: false, phase: "idle", message: "" })?.showButton).toBe(false);
  });
});

function signedInStore(): SessionStore & { current: TokenSession | null } {
  const store = memoryStore();
  store.current = {
    accessToken: "access-secret",
    refreshToken: "refresh-secret",
    email: "analyst@example.com",
    expiresAt: Date.now() + 60 * 60 * 1000,
  };
  return store;
}

function sampleInput() {
  return {
    clientSnapshotId: CLIENT_ID,
    pageUrl: "https://example.com/home?token=REDACTED",
    pageTitle: "Example",
    inspectedAt: "2026-12-03T10:15:00.000Z",
    resourceUrls: ["https://example.com/app.js", "https://cdn.example/lib.js"],
  };
}

function acceptedBody(): Record<string, unknown> {
  return {
    snapshot_id: "b7e1c2a0-5d44-4f1a-8c3e-91a0d6e2c111",
    website_id: "3a9d0e77-6c21-4b55-9f10-2d8c4a1e7702",
    status: "accepted",
    inspected_at: "2026-12-03T10:15:00Z",
    page_origin: "https://example.com",
    counts: {
      first_party_resources: 1,
      third_party_resources: 1,
      omitted_resources: 0,
      duplicate_resources: 0,
      third_party_origins: 1,
    },
  };
}
