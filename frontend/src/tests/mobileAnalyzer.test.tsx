import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import { AuthProvider } from "../features/auth/AuthContext";
import { ThemeProvider } from "../hooks/ThemeContext";
import { tokenStorage } from "../services/apiClient";
import type { ApkAnalysisDetail, ApkAnalysisListItem } from "../types/api";

const mockUser = {
  id: "00000000-0000-0000-0000-000000000001",
  email: "analyst@privacylens.test",
  full_name: "Privacy Analyst",
  role: "user",
  is_active: true,
  retention_days: 90,
  created_at: "2026-12-03T00:00:00Z",
  updated_at: "2026-12-03T00:00:00Z",
};

function renderApp(initialEntries: string[] = ["/mobile-analyzer"]) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <MemoryRouter initialEntries={initialEntries}>
            <AppRoutes />
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

function listItem(
  id: string,
  createdAt: string,
  applicationName = "Privacy Lens",
  packageName = "com.example.privacylens"
): ApkAnalysisListItem {
  return {
    id,
    status: "COMPLETED",
    package_name: packageName,
    application_name: applicationName,
    version_name: "1.2.3",
    version_code: "7",
    created_at: createdAt,
    permission_count: 2,
    sdk_match_count: 1,
    coverage: "complete",
  };
}

function detail(overrides: Partial<ApkAnalysisDetail> = {}): ApkAnalysisDetail {
  return {
    id: "analysis-1",
    status: "COMPLETED",
    package_name: "com.example.privacylens",
    application_name: "Privacy Lens",
    version_name: "1.2.3",
    version_code: "7",
    sha256: "a".repeat(64),
    permission_count: 2,
    sdk_match_count: 1,
    coverage: "complete",
    warnings: [{ code: "certificates_unavailable", message: "No certificate metadata was extracted." }],
    mobile_app_id: "app-1",
    file_size_bytes: 2048,
    dex_status: "completed",
    dex_coverage: "complete",
    classes_examined: 2,
    permission_catalog_version: "2026.12.03",
    sdk_catalog_version: "2026.12.03",
    limitations: {
      sdk_executed: "not_established",
      vendor_receipt: "not_established",
      apk_signature_validity: "not_assessed",
    },
    manifest_summary: {
      package_name: { availability: "present", value: "com.example.privacylens" },
      version_name: { availability: "present", value: "1.2.3" },
      min_sdk_version: { availability: "present", value: "21" },
      target_sdk_version: { availability: "present", value: "34" },
      application_label: { availability: "present", value: "Privacy Lens" },
      resolved_application_name: { availability: "present", value: "Privacy Lens" },
      component_count: 4,
      certificate_status: "unavailable",
      signature_blocks_present: [],
      apk_signature_verification: "not_assessed",
      certificate_trust: "not_assessed",
    },
    error_code: null,
    error_message: null,
    created_at: "2026-12-03T12:00:00Z",
    completed_at: "2026-12-03T12:00:01Z",
    unclassified_classes_examined: 2,
    unclassified_classes_unmatched: 1,
    ...overrides,
  };
}

const permissions = {
  items: [
    {
      id: "perm-1",
      permission_name: "android.permission.INTERNET",
      manifest_element: "uses-permission",
      max_sdk_version: null,
      catalog_status: "matched",
      description: "Allows the app to open network sockets.",
      category: "network",
      protection_level: "normal",
      privacy_relevance: "Network access can be used to send data.",
      documentation_reference: "https://developer.android.com/reference/android/Manifest.permission#INTERNET",
      catalog_version: "2026.12.03",
      evidence_type: "DECLARED",
      runtime_grant: "not_established",
      runtime_use: "not_established",
      evidence_id: "ev-perm",
    },
    {
      id: "perm-2",
      permission_name: "com.example.UNKNOWN_PERMISSION",
      manifest_element: "uses-permission",
      max_sdk_version: null,
      catalog_status: "unknown",
      description: null,
      category: null,
      protection_level: null,
      privacy_relevance: null,
      documentation_reference: "javascript:alert(1)",
      catalog_version: "2026.12.03",
      evidence_type: "DECLARED",
      runtime_grant: "not_established",
      runtime_use: "not_established",
      evidence_id: "ev-unknown",
    },
  ],
};

const sdks = {
  items: [
    {
      id: "sdk-1",
      sdk_id: "google_mobile_ads",
      display_name: "Google Mobile Ads",
      vendor: "Google",
      category: "advertising",
      matched_prefixes: ["Lcom/google/android/gms/ads/"],
      supporting_classes: ["Lcom/google/android/gms/ads/MobileAds;"],
      documentation_url: "https://developers.google.com/admob/android/quick-start",
      catalog_version: "2026.12.03",
      detection_method: "dex_class_prefix",
      confidence: 0.7,
      coverage: "complete",
      evidence_type: "INFERRED",
      evidence_id: "ev-sdk",
    },
  ],
};

const evidence = {
  items: [
    {
      id: "ev-hash",
      user_id: mockUser.id,
      scan_id: null,
      target_type: "MOBILE_APPLICATION",
      target_id: "app-1",
      platform: "ANDROID",
      evidence_category: "apk_file",
      evidence_type: "OBSERVED",
      title: "APK SHA-256",
      description: "The container gate computed the SHA-256.",
      observed_value: { sha256: "a".repeat(64) },
      normalized_value: "a".repeat(64),
      source: "apk_container_gate",
      source_reference: "apk:sha256:aaa",
      detection_method: "apk_container_inspection",
      confidence: 1,
      observed_at: "2026-12-03T12:00:00Z",
      created_at: "2026-12-03T12:00:00Z",
      additional_metadata: { file_retained: false },
    },
    {
      id: "ev-perm",
      user_id: mockUser.id,
      scan_id: null,
      target_type: "MOBILE_APPLICATION",
      target_id: "app-1",
      platform: "ANDROID",
      evidence_category: "android_permission",
      evidence_type: "DECLARED",
      title: "Declared permission: android.permission.INTERNET",
      description: "The manifest declares android.permission.INTERNET.",
      observed_value: { permission_name: "android.permission.INTERNET" },
      normalized_value: "android.permission.INTERNET",
      source: "androguard_manifest",
      source_reference: "AndroidManifest.xml",
      detection_method: "androguard_4_1_4_manifest",
      confidence: 1,
      observed_at: "2026-12-03T12:00:00Z",
      created_at: "2026-12-03T12:00:00Z",
      additional_metadata: {},
    },
    {
      id: "ev-sdk",
      user_id: mockUser.id,
      scan_id: null,
      target_type: "MOBILE_APPLICATION",
      target_id: "app-1",
      platform: "ANDROID",
      evidence_category: "android_sdk",
      evidence_type: "INFERRED",
      title: "SDK indicator: Google Mobile Ads",
      description: "A class descriptor matches the catalog prefix.",
      observed_value: { sdk_id: "google_mobile_ads" },
      normalized_value: "google_mobile_ads",
      source: "privacylens_android_sdk_catalog",
      source_reference: "https://developers.google.com/admob/android/quick-start",
      detection_method: "dex_class_prefix",
      confidence: 0.7,
      observed_at: "2026-12-03T12:00:00Z",
      created_at: "2026-12-03T12:00:00Z",
      additional_metadata: {},
    },
    {
      id: "ev-unknown",
      user_id: mockUser.id,
      scan_id: null,
      target_type: "MOBILE_APPLICATION",
      target_id: "app-1",
      platform: "ANDROID",
      evidence_category: "android_sdk",
      evidence_type: "UNKNOWN",
      title: "Unclassified Android code",
      description: "The SDK catalog cannot classify 1 of 2 inspected class descriptors.",
      observed_value: { classes_unmatched: 1 },
      normalized_value: "unclassified_android_code",
      source: "privacylens_android_sdk_catalog",
      source_reference: "sdk-catalog:2026.12.03",
      detection_method: "dex_class_prefix",
      confidence: 0.4,
      observed_at: "2026-12-03T12:00:00Z",
      created_at: "2026-12-03T12:00:00Z",
      additional_metadata: {},
    },
  ],
};

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function installFetch(handler: (url: string, init?: RequestInit) => Response | Promise<Response>) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    if (url.endsWith("/auth/me")) return jsonResponse(mockUser);
    return handler(url, init);
  });
}

beforeEach(() => {
  tokenStorage.clear();
  vi.restoreAllMocks();
});

describe("Android APK analyzer", () => {
  it("uploads an APK and shows the stored analysis", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    const user = userEvent.setup();
    let posted: FormData | null = null;
    let contentType: string | null = null;
    let releaseUpload: (value: Response) => void = () => undefined;
    const uploadGate = new Promise<Response>((resolve) => {
      releaseUpload = resolve;
    });
    installFetch((url, init) => {
      if (url.endsWith("/mobile/apk-analyses") && init?.method === "POST") {
        posted = init.body instanceof FormData ? init.body : null;
        contentType = new Headers(init.headers).get("Content-Type");
        return uploadGate;
      }
      if (url.includes("/mobile/apk-analyses?page=")) {
        return jsonResponse({ items: [listItem("analysis-1", "2026-12-03T12:00:00Z")], total: 1, page: 1, page_size: 10 });
      }
      if (url.endsWith("/mobile/apk-analyses/analysis-1")) return jsonResponse(detail());
      if (url.endsWith("/permissions")) return jsonResponse(permissions);
      if (url.endsWith("/sdks")) return jsonResponse(sdks);
      if (url.endsWith("/evidence")) return jsonResponse(evidence);
      return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
    });
    renderApp();
    const input = await screen.findByLabelText(/apk file/i);
    const file = new File(["apk-bytes"], "sample.apk", { type: "application/octet-stream" });
    await user.upload(input, file);
    expect(screen.getByText(/sample\.apk/)).toBeInTheDocument();
    expect(screen.getByText(/9 bytes/)).toBeInTheDocument();
    void user.click(screen.getByRole("button", { name: /upload and analyze/i }));
    expect(await screen.findByText(/Analyzing APK/i)).toBeInTheDocument();
    releaseUpload(jsonResponse(detail()));
    expect(await screen.findByTestId("analysis-status")).toHaveAttribute("data-status", "COMPLETED");
    expect(screen.getAllByText("com.example.privacylens").length).toBeGreaterThan(0);
    expect(posted).toBeInstanceOf(FormData);
    expect((posted as unknown as FormData).get("file")).toBeInstanceOf(File);
    expect(contentType).toBeNull();
  });

  it("rejects an empty file and an oversized file before calling the API", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    const user = userEvent.setup();
    const fetchSpy = installFetch((url) => {
      if (url.includes("/mobile/apk-analyses")) {
        return jsonResponse({ items: [], total: 0, page: 1, page_size: 10 });
      }
      return jsonResponse({}, 404);
    });
    renderApp();
    const input = await screen.findByLabelText(/apk file/i);
    await user.upload(input, new File([], "empty.apk"));
    await user.click(screen.getByRole("button", { name: /upload and analyze/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/empty files are not accepted/i);
    expect(fetchSpy.mock.calls.some((call) => String(call[0]).includes("/mobile/apk-analyses") && call[1]?.method === "POST")).toBe(false);

    const oversized = new File(["x"], "big.apk");
    Object.defineProperty(oversized, "size", { value: 32 * 1024 * 1024 + 1 });
    await user.upload(input, oversized);
    await user.click(screen.getByRole("button", { name: /upload and analyze/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/32 MiB/);
    expect(fetchSpy.mock.calls.some((call) => call[1]?.method === "POST")).toBe(false);
  });

  it("shows the server message for an upload that is too large", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    const user = userEvent.setup();
    installFetch((url, init) => {
      if (url.includes("/mobile/apk-analyses?page=")) {
        return jsonResponse({ items: [], total: 0, page: 1, page_size: 10 });
      }
      if (url.endsWith("/mobile/apk-analyses") && init?.method === "POST") {
        return jsonResponse({ error: { code: "payload_too_large", message: "The uploaded APK exceeds the size limit." } }, 413);
      }
      return jsonResponse({}, 404);
    });
    renderApp();
    await user.upload(await screen.findByLabelText(/apk file/i), new File(["apk"], "sample.apk"));
    await user.click(screen.getByRole("button", { name: /upload and analyze/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/32 MiB upload limit/i);
    expect(screen.queryByText(/Traceback/)).not.toBeInTheDocument();
  });

  it("ends the session when the upload is unauthorized", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    const user = userEvent.setup();
    installFetch((url, init) => {
      if (url.includes("/mobile/apk-analyses?page=")) {
        return jsonResponse({ items: [], total: 0, page: 1, page_size: 10 });
      }
      if (init?.method === "POST") {
        return jsonResponse({ error: { code: "unauthorized", message: "Missing token" } }, 401);
      }
      return jsonResponse({}, 404);
    });
    renderApp();
    await user.upload(await screen.findByLabelText(/apk file/i), new File(["apk"], "sample.apk"));
    await user.click(screen.getByRole("button", { name: /upload and analyze/i }));
    expect(await screen.findByText(/Sign in to PRIVACYLENS/i)).toBeInTheDocument();
    expect(screen.queryByText("fake-access")).not.toBeInTheDocument();
  });

  it("shows a completed analysis, unknown permissions, SDK matches, warnings, and evidence types", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    installFetch((url) => {
      if (url.includes("/mobile/apk-analyses?page=")) {
        return jsonResponse({ items: [listItem("analysis-1", "2026-12-03T12:00:00Z")], total: 1, page: 1, page_size: 10 });
      }
      if (url.endsWith("/mobile/apk-analyses/analysis-1")) return jsonResponse(detail());
      if (url.endsWith("/permissions")) return jsonResponse(permissions);
      if (url.endsWith("/sdks")) return jsonResponse(sdks);
      if (url.endsWith("/evidence")) return jsonResponse(evidence);
      return jsonResponse({}, 404);
    });
    renderApp(["/mobile-analyzer/analysis-1"]);
    const status = await screen.findByTestId("analysis-status");
    expect(status).toHaveAttribute("data-status", "COMPLETED");
    expect(status).toHaveTextContent(/does not mean the application is safe/i);
    expect(await screen.findByText("com.example.UNKNOWN_PERMISSION")).toBeInTheDocument();
    expect(screen.getByText("Unknown permission")).toBeInTheDocument();
    expect(screen.getAllByText("Not established").length).toBeGreaterThan(0);
    expect(await screen.findByText("Google Mobile Ads")).toBeInTheDocument();
    expect(screen.getByText("Lcom/google/android/gms/ads/MobileAds;")).toBeInTheDocument();
    expect(screen.getAllByText("0.7").length).toBeGreaterThan(0);
    expect(screen.getByText(/does not prove initialization/i)).toBeInTheDocument();
    expect(screen.getByText(/not labeled malicious/i)).toBeInTheDocument();
    expect(screen.getByText("No certificate metadata was extracted.")).toBeInTheDocument();
    expect(screen.getAllByText("Not assessed").length).toBeGreaterThan(0);
    const evidenceRegion = screen.getByRole("region", { name: "Evidence" });
    expect(evidenceRegion).toHaveTextContent("OBSERVED");
    expect(evidenceRegion).toHaveTextContent("DECLARED");
    expect(evidenceRegion).toHaveTextContent("INFERRED");
    expect(evidenceRegion).toHaveTextContent("UNKNOWN");
    const permissionsRegion = screen.getByRole("region", { name: "Declared permissions" });
    expect(permissionsRegion.querySelector('a[href^="javascript:"]')).toBeNull();
  });

  it("shows a partial analysis as incomplete", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    installFetch((url) => {
      if (url.includes("?page=")) return jsonResponse({ items: [], total: 0, page: 1, page_size: 10 });
      if (url.endsWith("/analysis-partial")) {
        return jsonResponse(
          detail({
            id: "analysis-partial",
            status: "PARTIALLY_COMPLETED",
            coverage: "partial",
            dex_status: "partial",
            dex_coverage: "partial",
            classes_examined: 1,
          })
        );
      }
      if (url.endsWith("/permissions")) return jsonResponse({ items: [] });
      if (url.endsWith("/sdks")) return jsonResponse({ items: [] });
      if (url.endsWith("/evidence")) return jsonResponse({ items: [] });
      return jsonResponse({}, 404);
    });
    renderApp(["/mobile-analyzer/analysis-partial"]);
    const status = await screen.findByTestId("analysis-status");
    expect(status).toHaveAttribute("data-status", "PARTIALLY_COMPLETED");
    expect(status).toHaveTextContent("Partially completed");
    expect(status).toHaveTextContent(/not a fully completed analysis/i);
    expect(screen.getAllByText("Partial").length).toBeGreaterThan(0);
  });

  it("shows a failed analysis without treating it as completed", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    installFetch((url) => {
      if (url.includes("?page=")) return jsonResponse({ items: [], total: 0, page: 1, page_size: 10 });
      if (url.endsWith("/analysis-failed")) {
        return jsonResponse(
          detail({
            id: "analysis-failed",
            status: "FAILED",
            coverage: "not_available",
            package_name: null,
            application_name: null,
            version_name: null,
            version_code: null,
            permission_count: 0,
            sdk_match_count: 0,
            dex_status: "not_available",
            dex_coverage: "not_available",
            classes_examined: 0,
            warnings: [],
            error_code: "malformed_manifest",
            error_message: "The Android manifest could not be parsed.",
            unclassified_classes_examined: null,
            unclassified_classes_unmatched: null,
            manifest_summary: {},
          })
        );
      }
      if (url.endsWith("/permissions") || url.endsWith("/sdks") || url.endsWith("/evidence")) {
        return jsonResponse({ items: [] });
      }
      return jsonResponse({}, 404);
    });
    renderApp(["/mobile-analyzer/analysis-failed"]);
    const status = await screen.findByTestId("analysis-status");
    expect(status).toHaveAttribute("data-status", "FAILED");
    expect(status).toHaveTextContent("This is not a completed analysis.");
    expect(screen.getByText("The Android manifest could not be parsed.")).toBeInTheDocument();
    expect(screen.getByText("No unclassified-code summary was stored for this analysis.")).toBeInTheDocument();
  });

  it("renders manifest strings as text", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    const hostile = '<img src=x onerror=alert(1)>';
    installFetch((url) => {
      if (url.includes("?page=")) return jsonResponse({ items: [], total: 0, page: 1, page_size: 10 });
      if (url.endsWith("/analysis-1")) {
        return jsonResponse(
          detail({
            package_name: hostile,
            manifest_summary: {
              package_name: { availability: "present", value: hostile },
              application_label: { availability: "present", value: "<script>alert(1)</script>" },
            },
          })
        );
      }
      if (url.endsWith("/permissions") || url.endsWith("/sdks") || url.endsWith("/evidence")) {
        return jsonResponse({ items: [] });
      }
      return jsonResponse({}, 404);
    });
    renderApp(["/mobile-analyzer/analysis-1"]);
    const manifest = await screen.findByRole("region", { name: "Manifest information" });
    expect(manifest).toHaveTextContent(hostile);
    expect(manifest).toHaveTextContent("<script>alert(1)</script>");
    expect(manifest.querySelector("img")).toBeNull();
    expect(manifest.querySelector("script")).toBeNull();
  });

  it("paginates history and opens a previous analysis", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    const user = userEvent.setup();
    const requestedPages: string[] = [];
    installFetch((url) => {
      if (url.includes("/mobile/apk-analyses?page=")) {
        requestedPages.push(url);
        const page = new URL(url).searchParams.get("page");
        const items =
          page === "2"
            ? [listItem("analysis-old", "2026-12-01T00:00:00Z", "Older App", "com.example.older")]
            : [listItem("analysis-new", "2026-12-03T12:00:00Z")];
        return jsonResponse({ items, total: 11, page: Number(page), page_size: 10 });
      }
      if (url.endsWith("/mobile/apk-analyses/analysis-old")) {
        return jsonResponse(detail({ id: "analysis-old", application_name: "Older App" }));
      }
      if (url.endsWith("/permissions") || url.endsWith("/sdks") || url.endsWith("/evidence")) {
        return jsonResponse({ items: [] });
      }
      return jsonResponse({}, 404);
    });
    renderApp();
    expect(await screen.findByText("Privacy Lens")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /next page/i }));
    expect(await screen.findByText("com.example.older")).toBeInTheDocument();
    await waitFor(() => expect(requestedPages.some((url) => url.includes("page=2"))).toBe(true));
    await user.click(screen.getByRole("link", { name: /open analysis/i }));
    expect(await screen.findByTestId("analysis-status")).toHaveAttribute("data-status", "COMPLETED");
    expect(screen.getAllByText("Older App").length).toBeGreaterThan(0);
  });

  it("distinguishes an empty history from a history error", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    installFetch((url) => {
      if (url.includes("/mobile/apk-analyses?page=")) {
        return jsonResponse({ items: [], total: 0, page: 1, page_size: 10 });
      }
      return jsonResponse({}, 404);
    });
    const first = renderApp();
    expect(await screen.findByText(/No APK analyses yet/i)).toBeInTheDocument();
    expect(screen.queryByText(/could not be loaded/i)).not.toBeInTheDocument();
    first.unmount();

    installFetch((url) => {
      if (url.includes("/mobile/apk-analyses?page=")) {
        return jsonResponse({ error: { code: "request_failed", message: "database unavailable" } }, 500);
      }
      return jsonResponse({}, 404);
    });
    renderApp();
    expect(await screen.findByRole("alert")).toHaveTextContent(/APK history could not be loaded/i);
    expect(screen.queryByText(/No APK analyses yet/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/database unavailable/i)).not.toBeInTheDocument();
  });
});
