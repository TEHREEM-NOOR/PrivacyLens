import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import { AuthProvider } from "../features/auth/AuthContext";
import { ThemeProvider } from "../hooks/ThemeContext";
import { tokenStorage } from "../services/apiClient";

function renderApp(initialEntries: string[] = ["/"]) {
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

describe("PRIVACYLENS Frontend M1", () => {
  it("redirects unauthenticated users from protected route to login", async () => {
    renderApp(["/"]);
    expect(await screen.findByText(/Sign in to PRIVACYLENS/i)).toBeInTheDocument();
  });

  it("validates login form before calling backend", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const user = userEvent.setup();
    renderApp(["/login"]);

    await user.click(await screen.findByRole("button", { name: /sign in/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/valid email/i);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("validates registration form password rules", async () => {
    const user = userEvent.setup();
    renderApp(["/register"]);

    await user.type(await screen.findByLabelText(/full name/i), "Alex");
    await user.type(screen.getByLabelText(/email address/i), "alex@example.com");
    await user.type(screen.getByLabelText(/password/i), "short");
    await user.click(screen.getByRole("button", { name: /create account/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/at least 8 characters/i);
  });

  it("renders dashboard overview from live API and shows empty state when 0 records", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/auth/me")) {
        return new Response(JSON.stringify(mockUser), { status: 200 });
      }
      if (url.endsWith("/dashboard/overview")) {
        return new Response(
          JSON.stringify({
            total_websites: 2,
            total_mobile_apps: 0,
            total_scans: 0,
            total_evidence_records: 0,
            evidence_by_type: { OBSERVED: 0, DECLARED: 0, INFERRED: 0, UNKNOWN: 0 },
            recent_evidence: [],
            recent_scans: [],
          }),
          { status: 200 }
        );
      }
      if (url.endsWith("/system/info")) {
        return new Response(
          JSON.stringify({
            app_name: "PRIVACYLENS",
            version: "0.1.0",
            environment: "test",
            api_prefix: "/api/v1",
            modules: [{ module: "core_platform", status: "IMPLEMENTED", milestone: "M1" }],
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 404 });
    });

    renderApp(["/"]);
    expect(await screen.findByText(/Privacy Intelligence Overview/i)).toBeInTheDocument();
    expect(await screen.findByText(/No evidence records stored yet/i)).toBeInTheDocument();
  });

  it("renders Evidence Explorer records and Consent settings", async () => {
    tokenStorage.setTokens("fake-access", "fake-refresh");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/auth/me")) {
        return new Response(JSON.stringify(mockUser), { status: 200 });
      }
      if (url.includes("/evidence?")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: "ev-1",
                user_id: mockUser.id,
                scan_id: null,
                target_type: "WEBSITE",
                target_id: "site-1",
                platform: "WEB",
                evidence_category: "cookie",
                evidence_type: "OBSERVED",
                title: "Analytics cookie observed",
                description: "Observed _ga cookie",
                observed_value: { name: "_ga" },
                normalized_value: "_ga",
                source: "manual_entry",
                source_reference: "https://example.com",
                detection_method: "browser_cookie_jar",
                confidence: 1.0,
                observed_at: "2026-12-03T00:00:00Z",
                created_at: "2026-12-03T00:00:00Z",
                additional_metadata: {},
              },
            ],
            total: 1,
            page: 1,
            page_size: 10,
          }),
          { status: 200 }
        );
      }
      if (url.endsWith("/websites?page=1&page_size=50") || url.endsWith("/mobile/apps?page=1&page_size=50")) {
        return new Response(JSON.stringify({ items: [], total: 0, page: 1, page_size: 50 }), {
          status: 200,
        });
      }
      if (url.endsWith("/auth/consents") && (!init || init.method !== "PUT")) {
        return new Response(
          JSON.stringify([
            {
              category: "EXTERNAL_AI_PROCESSING",
              granted: false,
              policy_version: "1.0",
              purpose: "Allow LLM analysis",
              decided_at: null,
            },
          ]),
          { status: 200 }
        );
      }
      if (url.endsWith("/auth/consents/history")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.endsWith("/auth/consents/EXTERNAL_AI_PROCESSING") && init?.method === "PUT") {
        return new Response(
          JSON.stringify({
            category: "EXTERNAL_AI_PROCESSING",
            granted: true,
            policy_version: "1.0",
            purpose: "Allow LLM analysis",
            decided_at: "2026-12-03T00:01:00Z",
          }),
          { status: 200 }
        );
      }
      return new Response("{}", { status: 404 });
    });

    const user = userEvent.setup();
    renderApp(["/evidence"]);
    expect(await screen.findByText("Analytics cookie observed")).toBeInTheDocument();

    // Navigate to Settings and toggle consent
    await user.click(screen.getByRole("link", { name: /settings/i }));
    const checkbox = await screen.findByLabelText("Consent EXTERNAL_AI_PROCESSING");
    expect(checkbox).not.toBeChecked();
    await user.click(checkbox);
    await waitFor(() => expect(globalThis.fetch).toHaveBeenCalled());
  });
});
