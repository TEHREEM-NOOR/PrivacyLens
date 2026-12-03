export const INSPECT_ACTIVE_TAB_MESSAGE = "INSPECT_ACTIVE_TAB" as const;

export interface InspectActiveTabMessage {
  type: typeof INSPECT_ACTIVE_TAB_MESSAGE;
}

export function isInspectActiveTabMessage(value: unknown): value is InspectActiveTabMessage {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const record = value as { type?: unknown };
  return Object.keys(record).length === 1 && record.type === INSPECT_ACTIVE_TAB_MESSAGE;
}

export const AUTH_STATE_MESSAGE = "AUTH_STATE" as const;
export const LOGIN_MESSAGE = "LOGIN" as const;
export const LOGOUT_MESSAGE = "LOGOUT" as const;
export const SYNC_SNAPSHOT_MESSAGE = "SYNC_SNAPSHOT" as const;
export const LIST_SNAPSHOTS_MESSAGE = "LIST_SNAPSHOTS" as const;
export const GET_SNAPSHOT_MESSAGE = "GET_SNAPSHOT" as const;

export interface AuthStateMessage {
  type: typeof AUTH_STATE_MESSAGE;
}

export interface LoginMessage {
  type: typeof LOGIN_MESSAGE;
  email: string;
  password: string;
}

export interface LogoutMessage {
  type: typeof LOGOUT_MESSAGE;
}

export interface SyncSnapshotMessage {
  type: typeof SYNC_SNAPSHOT_MESSAGE;
  clientSnapshotId: string;
  pageUrl: string;
  pageTitle: string;
  inspectedAt: string;
  resourceUrls: string[];
}

export interface ListSnapshotsMessage {
  type: typeof LIST_SNAPSHOTS_MESSAGE;
  page: number;
}

export interface GetSnapshotMessage {
  type: typeof GET_SNAPSHOT_MESSAGE;
  snapshotId: string;
}

export type AccountMessage =
  | AuthStateMessage
  | LoginMessage
  | LogoutMessage
  | SyncSnapshotMessage
  | ListSnapshotsMessage
  | GetSnapshotMessage;

export function isAccountMessage(value: unknown): value is AccountMessage {
  if (!isExactRecord(value)) {
    return false;
  }
  if (value.type === AUTH_STATE_MESSAGE || value.type === LOGOUT_MESSAGE) {
    return Object.keys(value).length === 1;
  }
  if (value.type === LOGIN_MESSAGE) {
    return (
      Object.keys(value).length === 3 &&
      typeof value.email === "string" &&
      typeof value.password === "string" &&
      value.email.length <= 320 &&
      value.password.length > 0 &&
      value.password.length <= 128
    );
  }
  if (value.type === SYNC_SNAPSHOT_MESSAGE) {
    return (
      Object.keys(value).length === 6 &&
      isUuid(value.clientSnapshotId) &&
      typeof value.pageUrl === "string" &&
      typeof value.pageTitle === "string" &&
      typeof value.inspectedAt === "string" &&
      Array.isArray(value.resourceUrls) &&
      value.resourceUrls.length <= 300 &&
      value.resourceUrls.every((item) => typeof item === "string")
    );
  }
  if (value.type === LIST_SNAPSHOTS_MESSAGE) {
    return Object.keys(value).length === 2 && Number.isInteger(value.page) && (value.page as number) >= 1;
  }
  if (value.type === GET_SNAPSHOT_MESSAGE) {
    return Object.keys(value).length === 2 && isUuid(value.snapshotId);
  }
  return false;
}

export function isTrustedExtensionSender(
  sender: { id?: string; url?: string },
  extensionId: string,
): boolean {
  if (!extensionId || sender.id !== extensionId || typeof sender.url !== "string") {
    return false;
  }
  return sender.url.startsWith(`chrome-extension://${extensionId}/`);
}

function isExactRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isUuid(value: unknown): value is string {
  return (
    typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
  );
}
