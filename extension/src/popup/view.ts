import { isInspectionResult, PAGE_MESSAGES } from "../inspection/inspect";
import type { InspectionReport } from "../shared/types";

export const EMPTY_STATUS = "No inspection yet. Choose Inspect Current Page to read the active tab.";
export const INSPECTING_STATUS = "Inspecting the active tab…";
export const COMPLETE_STATUS =
  "Inspection finished. This result stays on this device until you choose Sync Snapshot.";

export const SYNC_EXPLANATION =
  "Sync Snapshot sends this inspection's page address, title, time, and resource URLs to your PRIVACYLENS account. It does not send page text, cookies, or form contents. Nothing is uploaded until you click Sync Snapshot.";

export interface SyncPanel {
  explanation: string;
  showSignInHint: boolean;
  showButton: boolean;
  buttonDisabled: boolean;
  status: string;
  tone: "idle" | "syncing" | "success" | "error" | "consent";
}

export function syncPanel(input: {
  hasReport: boolean;
  authenticated: boolean;
  phase: "idle" | "syncing" | "accepted" | "already_stored" | "consent_denied" | "error";
  message: string;
}): SyncPanel | null {
  if (!input.hasReport) {
    return null;
  }
  if (input.phase === "syncing") {
    return {
      explanation: SYNC_EXPLANATION,
      showSignInHint: false,
      showButton: input.authenticated,
      buttonDisabled: true,
      status: "Sending this inspection to your PRIVACYLENS account…",
      tone: "syncing",
    };
  }
  if (input.phase === "accepted") {
    return {
      explanation: SYNC_EXPLANATION,
      showSignInHint: false,
      showButton: false,
      buttonDisabled: true,
      status: input.message,
      tone: "success",
    };
  }
  if (input.phase === "already_stored") {
    return {
      explanation: SYNC_EXPLANATION,
      showSignInHint: false,
      showButton: false,
      buttonDisabled: true,
      status: input.message,
      tone: "success",
    };
  }
  if (input.phase === "consent_denied") {
    return {
      explanation: SYNC_EXPLANATION,
      showSignInHint: false,
      showButton: input.authenticated,
      buttonDisabled: false,
      status: input.message,
      tone: "consent",
    };
  }
  if (!input.authenticated) {
    return {
      explanation: SYNC_EXPLANATION,
      showSignInHint: true,
      showButton: false,
      buttonDisabled: true,
      status: input.phase === "error" ? input.message : "",
      tone: input.phase === "error" ? "error" : "idle",
    };
  }
  return {
    explanation: SYNC_EXPLANATION,
    showSignInHint: false,
    showButton: true,
    buttonDisabled: false,
    status: input.phase === "error" ? input.message : "",
    tone: input.phase === "error" ? "error" : "idle",
  };
}

export interface PopupView {
  state: "empty" | "inspecting" | "complete" | "unsupported" | "error";
  status: string;
  report: InspectionReport | null;
}

export function viewForIdle(): PopupView {
  return { state: "empty", status: EMPTY_STATUS, report: null };
}

export function viewForInspecting(): PopupView {
  return { state: "inspecting", status: INSPECTING_STATUS, report: null };
}

export function viewForResult(result: unknown): PopupView {
  if (!isInspectionResult(result)) {
    return { state: "error", status: PAGE_MESSAGES.failed, report: null };
  }
  if (!result.ok) {
    return {
      state: result.code === "unsupported_page" ? "unsupported" : "error",
      status: result.message,
      report: null,
    };
  }
  return { state: "complete", status: COMPLETE_STATUS, report: result.report };
}
