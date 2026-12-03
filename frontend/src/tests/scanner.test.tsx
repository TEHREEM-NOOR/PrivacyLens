import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import { AuthProvider } from "../features/auth/AuthContext";
import { ThemeProvider } from "../hooks/ThemeContext";
import { tokenStorage } from "../services/apiClient";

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

function renderApp(initialEntries: string[] = ["/website-scanner"]) {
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

function page(items: unknown[], total = items.length) {
  return JSON.stringify({ items, total, page: 1, page_size: 50 });
}

beforeEach(() => {
  tokenStorage.clear();
  vi.restoreAllMocks();
});

describe("Website scanner frontend", () => {
  it("validates the scanner form before calling the API", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/auth/me")) return new Response(JSON.stringify(mockUser), { status: 200 });
      return new Response("{}", { status: 404 });
    });
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByRole("button", { name: /start scan/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/enter a website url/i);
    expect(fetchSpy.mock.calls.some((call) => String(call[0]).includes("/scans"))).toBe(false);

    await user.type(screen.getByLabelText(/website url/i), "javascript:alert(1)");
    await user.click(screen.getByRole("button", { name: /start scan/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/http or https/i);
  });

  it("submits a scan, shows the loading state, and renders unknown and inferred results", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    let releaseScan: (value: Response) => void = () => undefined;
    const scanGate = new Promise<Response>((resolve) => {
      releaseScan = resolve;
    });
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/auth/me")) return new Response(JSON.stringify(mockUser), { status: 200 });
      if (url.endsWith("/scans") && init?.method === "POST") return scanGate;
      if (url.endsWith("/scans/scan-1")) {
        return new Response(
          JSON.stringify({
            id: "scan-1",
            user_id: mockUser.id,
            target_type: "WEBSITE",
            target_id: "site-1",
            scan_type: "website_privacy",
            status: "COMPLETED",
            error_message: null,
            started_at: "2026-12-03T00:00:00Z",
            completed_at: "2026-12-03T00:01:00Z",
            summary_metrics: {
              cookie_count: 1,
              storage_count: 0,
              network_count: 1,
              known_tracker_count: 1,
              unknown_domain_count: 1,
            },
            created_at: "2026-12-03T00:00:00Z",
            updated_at: "2026-12-03T00:01:00Z",
            website_domain: "example.com",
            website_url: "https://example.com/privacy",
          }),
          { status: 200 }
        );
      }
      if (url.includes("/scans/scan-1/cookies")) {
        return new Response(
          page([
            {
              id: "cookie-1",
              scan_id: "scan-1",
              website_id: "site-1",
              name: "_ga",
              domain: "example.com",
              path: "/",
              expires_at: null,
              is_secure: null,
              is_http_only: null,
              same_site: null,
              party_type: "first_party",
              persistence_type: "persistent",
              known_provider: null,
              purpose: null,
              classification_basis: null,
            },
          ]),
          { status: 200 }
        );
      }
      if (url.includes("/scans/scan-1/storage")) return new Response(page([]), { status: 200 });
      if (url.includes("/scans/scan-1/network")) {
        return new Response(
          page([
            {
              id: "net-1",
              scan_id: "scan-1",
              website_id: "site-1",
              request_url: "https://example.com/privacy",
              destination_domain: "example.com",
              resource_type: "document",
              http_method: "GET",
              status_code: 200,
              is_third_party: false,
              party_type: "first_party",
              category: "unknown",
            },
          ]),
          { status: 200 }
        );
      }
      if (url.includes("/scans/scan-1/resources")) return new Response(page([]), { status: 200 });
      if (url.includes("/scans/scan-1/assessments")) {
        return new Response(
          page([
            {
              id: "assess-known",
              evidence_type: "INFERRED",
              classification_status: "known_tracker",
              observed_hostname: "www.google-analytics.com",
              normalized_hostname: "www.google-analytics.com",
              observation_type: "network_request",
              party_type: "third_party",
              matched_provider: "Google Analytics",
              matched_category: "analytics",
              detection_method: "tracker_dataset_explicit_subdomain",
              confidence: 0.8,
              confidence_basis: "Explicit subdomain rule.",
              dataset_version: "2026.12.03",
              source_reference: "https://developers.google.com/analytics",
              observation_reference: "network_request:0",
              observed_at: "2026-12-03T00:01:00Z",
              personal_data_transmission: "not_determined",
              malicious_assessment: "not_assessed",
            },
            {
              id: "assess-unknown",
              evidence_type: "UNKNOWN",
              classification_status: "unknown",
              observed_hostname: "example.com",
              normalized_hostname: "example.com",
              observation_type: "cookie",
              party_type: "first_party",
              matched_provider: null,
              matched_category: null,
              detection_method: "tracker_dataset_no_match",
              confidence: 0.4,
              confidence_basis: "No dataset match.",
              dataset_version: "2026.12.03",
              source_reference: "dataset:2026.12.03",
              observation_reference: "cookie:0",
              observed_at: "2026-12-03T00:01:00Z",
              personal_data_transmission: "not_determined",
              malicious_assessment: "not_assessed",
            },
          ]),
          { status: 200 }
        );
      }
      if (url.includes("/scans/scan-1/evidence")) {
        return new Response(
          page([
            {
              id: "ev-1",
              user_id: mockUser.id,
              scan_id: "scan-1",
              target_type: "WEBSITE",
              target_id: "site-1",
              platform: "WEB",
              evidence_category: "cookie_metadata",
              evidence_type: "OBSERVED",
              title: "Cookie metadata: _ga",
              description: "Observed metadata",
              observed_value: { name: "_ga" },
              normalized_value: "cookie:example.com:_ga",
              source: "privacylens_website_scanner",
              source_reference: "https://example.com/privacy",
              detection_method: "playwright_cookie_metadata",
              confidence: 1,
              observed_at: "2026-12-03T00:01:00Z",
              created_at: "2026-12-03T00:01:00Z",
              additional_metadata: {},
            },
          ]),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 404 });
    });

    const user = userEvent.setup();
    renderApp();
    await user.type(await screen.findByLabelText(/website url/i), "https://example.com/privacy");
    await user.click(screen.getByRole("button", { name: /start scan/i }));
    expect(await screen.findByText(/scanning website/i)).toBeInTheDocument();
    releaseScan(
      new Response(
        JSON.stringify({
          id: "scan-1",
          user_id: mockUser.id,
          target_type: "WEBSITE",
          target_id: "site-1",
          scan_type: "website_privacy",
          status: "COMPLETED",
          error_message: null,
          started_at: "2026-12-03T00:00:00Z",
          completed_at: "2026-12-03T00:01:00Z",
          summary_metrics: {},
          created_at: "2026-12-03T00:00:00Z",
          updated_at: "2026-12-03T00:01:00Z",
          website_domain: "example.com",
          website_url: "https://example.com/privacy",
        }),
        { status: 201 }
      )
    );
    expect(await screen.findByRole("heading", { name: /scan results/i })).toBeInTheDocument();
    expect(await screen.findByText("Known tracker")).toBeInTheDocument();
    expect(screen.getByText("Unknown domain")).toBeInTheDocument();
    expect(screen.getByText(/does not show that personal data was transmitted/i)).toBeInTheDocument();
    expect(screen.getByText("OBSERVED")).toBeInTheDocument();
    expect(screen.getByText("INFERRED")).toBeInTheDocument();
    expect(screen.getByText(/not confirmed trackers/i)).toBeInTheDocument();
  });

  it("shows an empty scan history", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/auth/me")) return new Response(JSON.stringify(mockUser), { status: 200 });
      if (url.includes("/scans?") || url.endsWith("/scans")) {
        if (init?.method === "POST") {
          return new Response(
            JSON.stringify({ error: { code: "domain_error", message: "This URL is blocked." } }),
            { status: 400 }
          );
        }
        return new Response(page([]), { status: 200 });
      }
      return new Response("{}", { status: 404 });
    });
    renderApp(["/scans"]);
    expect(await screen.findByText(/no scan runs recorded yet/i)).toBeInTheDocument();
  });

  it("shows the scanner error returned by the API", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/auth/me")) return new Response(JSON.stringify(mockUser), { status: 200 });
      if (url.endsWith("/scans") && init?.method === "POST") {
        return new Response(
          JSON.stringify({ error: { code: "domain_error", message: "This URL is blocked." } }),
          { status: 400 }
        );
      }
      return new Response("{}", { status: 404 });
    });
    const user = userEvent.setup();
    renderApp(["/website-scanner"]);
    await user.type(await screen.findByLabelText(/website url/i), "https://example.com");
    await user.click(screen.getByRole("button", { name: /start scan/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/blocked/i);
  });

  it("shows an error when scan history cannot be loaded", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/auth/me")) return new Response(JSON.stringify(mockUser), { status: 200 });
      if (url.includes("/scans")) {
        return new Response(
          JSON.stringify({ error: { code: "http_error", message: "Database unavailable." } }),
          { status: 503 }
        );
      }
      return new Response("{}", { status: 404 });
    });
    renderApp(["/scans"]);
    expect(await screen.findByRole("alert")).toHaveTextContent(/could not be loaded/i);
    expect(screen.queryByText(/no scan runs recorded yet/i)).not.toBeInTheDocument();
  });

  it("returns to the sign-in screen when the scan request is unauthorized", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/auth/me")) return new Response(JSON.stringify(mockUser), { status: 200 });
      if (url.endsWith("/scans") && init?.method === "POST") {
        return new Response(
          JSON.stringify({ error: { code: "unauthorized", message: "Session token has been revoked." } }),
          { status: 401 }
        );
      }
      return new Response("{}", { status: 404 });
    });
    const user = userEvent.setup();
    renderApp();
    await user.type(await screen.findByLabelText(/website url/i), "https://example.com");
    await user.click(screen.getByRole("button", { name: /start scan/i }));
    expect(await screen.findByText(/sign in to privacylens/i)).toBeInTheDocument();
  });
});
