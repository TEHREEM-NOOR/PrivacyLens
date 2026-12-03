import { createBackend } from "./backend-client";
import { chromeSessionStore, restrictSessionStorage } from "./session-store";
import { evaluatePageUrl, inspectionFromTab, PAGE_MESSAGES, publicFailure } from "../inspection/inspect";
import { probePageMetadata } from "../inspection/probe";
import { isAccountMessage, isInspectActiveTabMessage, isTrustedExtensionSender } from "../shared/messages";
import type { InspectionResult } from "../shared/types";

const backend = createBackend(chromeSessionStore, fetch);

void restrictSessionStorage();

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!isTrustedExtensionSender(sender, chrome.runtime.id)) {
    sendResponse(publicFailure(new Error("untrusted sender")));
    return false;
  }
  if (isInspectActiveTabMessage(message)) {
    void inspectActiveTab()
      .then((result) => {
        sendResponse(result);
      })
      .catch((error: unknown) => {
        sendResponse(publicFailure(error));
      });
    return true;
  }
  if (!isAccountMessage(message)) {
    return false;
  }
  void dispatchAccount(message)
    .then((result) => {
      sendResponse(result);
    })
    .catch(() => {
      sendResponse({ ok: false, code: "network", message: "The PRIVACYLENS service could not be reached." });
    });
  return true;
});

async function dispatchAccount(message: import("../shared/messages").AccountMessage) {
  if (message.type === "AUTH_STATE") {
    return backend.current();
  }
  if (message.type === "LOGIN") {
    return backend.login(message.email, message.password);
  }
  if (message.type === "LOGOUT") {
    return backend.logout();
  }
  if (message.type === "SYNC_SNAPSHOT") {
    return backend.sync({
      clientSnapshotId: message.clientSnapshotId,
      pageUrl: message.pageUrl,
      pageTitle: message.pageTitle,
      inspectedAt: message.inspectedAt,
      resourceUrls: message.resourceUrls,
    });
  }
  if (message.type === "LIST_SNAPSHOTS") {
    return backend.list(message.page);
  }
  return backend.detail(message.snapshotId);
}

async function inspectActiveTab(): Promise<InspectionResult> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) {
    return { ok: false, code: "inspection_error", message: PAGE_MESSAGES.noActiveTab };
  }

  const guard = evaluatePageUrl(tab.url);
  if (!guard.ok) {
    return guard;
  }

  const [injection] = await chrome.scripting.executeScript({
    target: { tabId: tab.id, allFrames: false },
    world: "MAIN",
    func: probePageMetadata,
  });

  return inspectionFromTab({
    tabUrl: tab.url,
    tabTitle: tab.title,
    probe: injection?.result,
    now: new Date(),
  });
}
