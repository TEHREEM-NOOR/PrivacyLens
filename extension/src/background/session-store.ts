export interface TokenSession {
  accessToken: string;
  refreshToken: string;
  email: string;
  expiresAt: number;
}

export interface SessionStore {
  read(): Promise<TokenSession | null>;
  write(session: TokenSession): Promise<void>;
  clear(): Promise<void>;
}

const ACCESS = "privacylens_access_token";
const REFRESH = "privacylens_refresh_token";
const EMAIL = "privacylens_email";
const EXPIRES = "privacylens_access_expires_at";

let trustedContexts: Promise<void> | null = null;

/** Content scripts cannot read session tokens. This extension does not register any. */
export function restrictSessionStorage(): Promise<void> {
  if (!trustedContexts) {
    trustedContexts = chrome.storage.session
      .setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" })
      .catch((error: unknown) => {
        trustedContexts = null;
        throw error;
      });
  }
  return trustedContexts;
}

export const chromeSessionStore: SessionStore = {
  async read() {
    await restrictSessionStorage();
    const stored = await chrome.storage.session.get([ACCESS, REFRESH, EMAIL, EXPIRES]);
    if (
      typeof stored[ACCESS] !== "string" ||
      typeof stored[REFRESH] !== "string" ||
      typeof stored[EMAIL] !== "string" ||
      typeof stored[EXPIRES] !== "number"
    ) {
      return null;
    }
    return {
      accessToken: stored[ACCESS],
      refreshToken: stored[REFRESH],
      email: stored[EMAIL],
      expiresAt: stored[EXPIRES],
    };
  },
  async write(session) {
    await restrictSessionStorage();
    await chrome.storage.session.set({
      [ACCESS]: session.accessToken,
      [REFRESH]: session.refreshToken,
      [EMAIL]: session.email,
      [EXPIRES]: session.expiresAt,
    });
  },
  async clear() {
    await restrictSessionStorage();
    await chrome.storage.session.remove([ACCESS, REFRESH, EMAIL, EXPIRES]);
  },
};
