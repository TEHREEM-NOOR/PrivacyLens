import { viewForIdle, viewForInspecting, viewForResult, syncPanel, type PopupView } from "./view";
import { PAGE_MESSAGES } from "../inspection/inspect";
import {
  AUTH_STATE_MESSAGE,
  GET_SNAPSHOT_MESSAGE,
  INSPECT_ACTIVE_TAB_MESSAGE,
  LIST_SNAPSHOTS_MESSAGE,
  LOGIN_MESSAGE,
  LOGOUT_MESSAGE,
  SYNC_SNAPSHOT_MESSAGE,
} from "../shared/messages";
import type { InspectionReport, ResourceObservation } from "../shared/types";

interface LocalInspection {
  clientSnapshotId: string;
  report: InspectionReport;
}

type SyncPhase = "idle" | "syncing" | "accepted" | "already_stored" | "consent_denied" | "error";

const inspectButton = document.querySelector<HTMLButtonElement>("#inspect-button");
const status = document.querySelector<HTMLElement>("#status");
const result = document.querySelector<HTMLElement>("#result");
const loginForm = document.querySelector<HTMLFormElement>("#login-form");
const loginButton = document.querySelector<HTMLButtonElement>("#login-button");
const logoutButton = document.querySelector<HTMLButtonElement>("#logout-button");
const syncButton = document.querySelector<HTMLButtonElement>("#sync-button");

let authenticated = false;
let localInspection: LocalInspection | null = null;
let syncPhase: SyncPhase = "idle";
let syncMessage = "";

loginForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  void submitLogin();
});
logoutButton?.addEventListener("click", () => {
  void submitLogout();
});
inspectButton?.addEventListener("click", () => {
  void runInspection();
});
syncButton?.addEventListener("click", () => {
  void submitSync();
});

applyView(viewForIdle());
applySync();
void refreshAccount();

async function refreshAccount(): Promise<void> {
  const response = await send({ type: AUTH_STATE_MESSAGE });
  authenticated = isRecord(response) && response.authenticated === true && typeof response.email === "string";
  const email = authenticated && isRecord(response) && typeof response.email === "string" ? response.email : "";
  const form = document.getElementById("login-form");
  const signedIn = document.getElementById("signed-in");
  const history = document.getElementById("history");
  if (form && signedIn && history) {
    form.hidden = authenticated;
    signedIn.hidden = !authenticated;
    history.hidden = !authenticated;
  }
  setText("signed-in-email", authenticated ? `Signed in as ${email}` : "");
  applySync();
  if (authenticated) {
    await loadHistory(1);
  }
}

async function submitLogin(): Promise<void> {
  const email = document.querySelector<HTMLInputElement>("#email")?.value ?? "";
  const password = document.querySelector<HTMLInputElement>("#password")?.value ?? "";
  if (loginButton) {
    loginButton.disabled = true;
  }
  setHiddenText("login-error", "");
  const response = await send({ type: LOGIN_MESSAGE, email, password });
  if (loginButton) {
    loginButton.disabled = false;
  }
  const passwordField = document.querySelector<HTMLInputElement>("#password");
  if (passwordField) {
    passwordField.value = "";
  }
  if (!isRecord(response) || response.ok !== true) {
    setHiddenText("login-error", messageFrom(response, "Sign-in could not be completed."));
    return;
  }
  await refreshAccount();
}

async function submitLogout(): Promise<void> {
  await send({ type: LOGOUT_MESSAGE });
  authenticated = false;
  syncPhase = "idle";
  syncMessage = "";
  clearHistory();
  await refreshAccount();
}

async function runInspection(): Promise<void> {
  applyView(viewForInspecting());
  localInspection = null;
  syncPhase = "idle";
  syncMessage = "";
  applySync();
  try {
    const response = await send({ type: INSPECT_ACTIVE_TAB_MESSAGE });
    const view = viewForResult(response);
    if (view.report) {
      localInspection = { clientSnapshotId: crypto.randomUUID(), report: view.report };
    }
    applyView(view);
  } catch {
    applyView(viewForResult({ ok: false, code: "inspection_error", message: PAGE_MESSAGES.failed }));
  }
  applySync();
}

async function submitSync(): Promise<void> {
  if (!localInspection || syncPhase === "syncing" || syncPhase === "accepted" || syncPhase === "already_stored") {
    return;
  }
  syncPhase = "syncing";
  syncMessage = "";
  applySync();
  const report = localInspection.report;
  const response = await send({
    type: SYNC_SNAPSHOT_MESSAGE,
    clientSnapshotId: localInspection.clientSnapshotId,
    pageUrl: report.page.url,
    pageTitle: report.page.title,
    inspectedAt: report.inspectedAt,
    resourceUrls: report.resources.map((resource) => resource.url),
  });
  if (!isRecord(response) || response.ok !== true) {
    const code = isRecord(response) && typeof response.code === "string" ? response.code : "error";
    syncPhase = code === "consent_denied" ? "consent_denied" : code === "signed_out" ? "idle" : "error";
    syncMessage = messageFrom(response, "The snapshot was not stored.");
    if (code === "signed_out") {
      authenticated = false;
      await refreshAccount();
    }
    applySync();
    return;
  }
  syncPhase = response.status === "already_stored" ? "already_stored" : "accepted";
  syncMessage =
    syncPhase === "already_stored"
      ? "This inspection was already stored. No second copy was created."
      : "Stored in your PRIVACYLENS account.";
  applySync();
  await loadHistory(1);
}

async function loadHistory(page: number): Promise<void> {
  const response = await send({ type: LIST_SNAPSHOTS_MESSAGE, page });
  const list = document.getElementById("history-list");
  const historyStatus = document.getElementById("history-status");
  if (!list || !historyStatus) {
    return;
  }
  list.replaceChildren();
  if (!isRecord(response) || response.ok !== true || !Array.isArray(response.items)) {
    historyStatus.hidden = false;
    historyStatus.textContent = messageFrom(response, "Saved snapshots could not be loaded.");
    list.hidden = true;
    return;
  }
  if (response.items.length === 0) {
    historyStatus.hidden = false;
    historyStatus.textContent = "No saved snapshots yet.";
    list.hidden = true;
    return;
  }
  historyStatus.hidden = true;
  historyStatus.textContent = "";
  list.hidden = false;
  for (const item of response.items) {
    if (!isRecord(item) || typeof item.snapshotId !== "string") {
      continue;
    }
    const button = document.createElement("button");
    button.type = "button";
    button.className = "history-item";
    const title = typeof item.pageTitle === "string" && item.pageTitle ? item.pageTitle : "Untitled page";
    const origin = typeof item.pageOrigin === "string" ? item.pageOrigin : "";
    const first = typeof item.firstPartyResources === "number" ? item.firstPartyResources : 0;
    const third = typeof item.thirdPartyResources === "number" ? item.thirdPartyResources : 0;
    button.textContent = `${title} — ${origin} — ${first} first-party, ${third} third-party`;
    button.addEventListener("click", () => {
      void openStored(item.snapshotId as string);
    });
    list.append(button);
  }
}

async function openStored(snapshotId: string): Promise<void> {
  const response = await send({ type: GET_SNAPSHOT_MESSAGE, snapshotId });
  const detail = document.getElementById("stored-detail");
  if (!detail || !isRecord(response) || response.ok !== true) {
    setText("history-status", messageFrom(response, "That saved snapshot is not available."));
    const historyStatus = document.getElementById("history-status");
    if (historyStatus) {
      historyStatus.hidden = false;
    }
    return;
  }
  detail.hidden = false;
  setText("stored-title", typeof response.pageTitle === "string" ? response.pageTitle : "Untitled page");
  setText("stored-origin", typeof response.pageOrigin === "string" ? response.pageOrigin : "");
  setText("stored-time", typeof response.inspectedAt === "string" ? formatTimestamp(response.inspectedAt) : "");
  setText("stored-first", String(response.firstPartyResources ?? ""));
  setText("stored-third", String(response.thirdPartyResources ?? ""));
  const resources = document.getElementById("stored-resources");
  if (resources) {
    resources.replaceChildren();
    if (Array.isArray(response.resources)) {
      for (const resource of response.resources) {
        if (!isRecord(resource) || typeof resource.sanitizedUrl !== "string") {
          continue;
        }
        resources.append(resourceItem({
          url: resource.sanitizedUrl,
          origin: typeof resource.origin === "string" ? resource.origin : "",
          party: resource.party === "first_party" ? "first_party" : "third_party",
        }));
      }
    }
  }
}

function applyView(view: PopupView): void {
  if (!status || !result || !inspectButton) {
    return;
  }
  status.textContent = view.status;
  status.dataset.tone = view.state;
  inspectButton.disabled = view.state === "inspecting";
  inspectButton.textContent = view.state === "inspecting" ? "Inspecting…" : "Inspect Current Page";
  if (!view.report) {
    result.hidden = true;
    clearResults();
    return;
  }
  result.hidden = false;
  fillReport(view.report);
}

function applySync(): void {
  const panel = document.getElementById("sync-panel");
  const view = syncPanel({
    hasReport: localInspection !== null,
    authenticated,
    phase: syncPhase,
    message: syncMessage,
  });
  if (!panel || !syncButton) {
    return;
  }
  if (!view) {
    panel.hidden = true;
    return;
  }
  panel.hidden = false;
  setText("sync-explanation", view.explanation);
  const hint = document.getElementById("sync-signin-hint");
  if (hint) {
    hint.hidden = !view.showSignInHint;
  }
  syncButton.hidden = !view.showButton;
  syncButton.disabled = view.buttonDisabled;
  const syncStatus = document.getElementById("sync-status");
  if (syncStatus) {
    syncStatus.textContent = view.status;
    syncStatus.dataset.tone = view.tone;
  }
}

function clearHistory(): void {
  document.getElementById("history-list")?.replaceChildren();
  const detail = document.getElementById("stored-detail");
  if (detail) {
    detail.hidden = true;
  }
}

function clearResults(): void {
  setText("page-title", "");
  setText("page-url", "");
  setText("page-origin", "");
  setText("inspected-at", "");
  setText("first-party-count", "");
  setText("third-party-count", "");
  setText("omitted-note", "");
  setText("disclaimer", "");
  setText("origins-empty", "");
  setText("resources-empty", "");
  document.getElementById("origin-list")?.replaceChildren();
  document.getElementById("resource-list")?.replaceChildren();
  hide("omitted-note");
  hide("origins-empty");
  hide("resources-empty");
  hide("origin-list");
  hide("resource-list");
}

function fillReport(report: InspectionReport): void {
  setText("page-title", report.page.title);
  setText("page-url", report.page.url);
  setText("page-origin", report.page.origin);
  setText("inspected-at", formatTimestamp(report.inspectedAt));
  setText("first-party-count", String(report.counts.firstPartyResources));
  setText("third-party-count", String(report.counts.thirdPartyResources));
  setText("disclaimer", report.disclaimer);

  const omitted = document.getElementById("omitted-note");
  if (omitted) {
    if (report.counts.omittedResources > 0) {
      omitted.hidden = false;
      omitted.textContent = `${report.counts.omittedResources} resource entries were omitted because they were not http(s) URLs or exceeded the inspection limit.`;
    } else {
      omitted.hidden = true;
      omitted.textContent = "";
    }
  }

  const originsEmpty = document.getElementById("origins-empty");
  const originList = document.getElementById("origin-list");
  if (originsEmpty && originList) {
    originList.replaceChildren();
    if (report.thirdPartyOrigins.length === 0) {
      originsEmpty.hidden = false;
      originsEmpty.textContent = "No third-party origins were visible in the resource timing buffer.";
      originList.hidden = true;
    } else {
      originsEmpty.hidden = true;
      originsEmpty.textContent = "";
      originList.hidden = false;
      for (const origin of report.thirdPartyOrigins) {
        originList.append(listItem(origin));
      }
    }
  }

  const resourcesEmpty = document.getElementById("resources-empty");
  const resourceList = document.getElementById("resource-list");
  if (resourcesEmpty && resourceList) {
    resourceList.replaceChildren();
    if (report.resources.length === 0) {
      resourcesEmpty.hidden = false;
      resourcesEmpty.textContent = "No http or https resource URLs were visible in the resource timing buffer.";
      resourceList.hidden = true;
    } else {
      resourcesEmpty.hidden = true;
      resourcesEmpty.textContent = "";
      resourceList.hidden = false;
      for (const resource of report.resources) {
        resourceList.append(resourceItem(resource));
      }
    }
  }
}

function resourceItem(resource: ResourceObservation): HTMLLIElement {
  const item = document.createElement("li");
  const party = document.createElement("span");
  party.className = "party";
  party.textContent = resource.party === "first_party" ? "First-party" : "Third-party";
  const url = document.createElement("span");
  url.textContent = resource.url;
  item.append(party, document.createTextNode(" "), url);
  return item;
}

function listItem(text: string): HTMLLIElement {
  const item = document.createElement("li");
  item.textContent = text;
  return item;
}

function formatTimestamp(value: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return `${parsed.toLocaleString()} (${value})`;
}

async function send(message: unknown): Promise<unknown> {
  try {
    return await chrome.runtime.sendMessage(message);
  } catch {
    return { ok: false, code: "network", message: "The PRIVACYLENS service could not be reached." };
  }
}

function messageFrom(response: unknown, fallback: string): string {
  if (isRecord(response) && typeof response.message === "string" && response.message.trim()) {
    return response.message;
  }
  return fallback;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function setText(id: string, text: string): void {
  const node = document.getElementById(id);
  if (node) {
    node.textContent = text;
  }
}

function setHiddenText(id: string, text: string): void {
  const node = document.getElementById(id);
  if (!node) {
    return;
  }
  node.hidden = text.length === 0;
  node.textContent = text;
}

function hide(id: string): void {
  const node = document.getElementById(id);
  if (node) {
    node.hidden = true;
  }
}
