import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "./components/ProtectedRoute";
import { AuthProvider } from "./features/auth/AuthContext";
import { ThemeProvider } from "./hooks/ThemeContext";
import { DashboardLayout } from "./layouts/DashboardLayout";
import { EvidenceExplorerPage } from "./pages/EvidenceExplorerPage";
import { LoginPage } from "./pages/LoginPage";
import { MobileAnalyzerPage } from "./pages/MobileAnalyzerPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PlannedModulePage } from "./pages/PlannedModulePage";
import { RegisterPage } from "./pages/RegisterPage";
import { ScanHistoryPage } from "./pages/ScanHistoryPage";
import { ScanResultPage } from "./pages/ScanResultPage";
import { WebsiteScannerPage } from "./pages/WebsiteScannerPage";
import { SettingsPage } from "./pages/SettingsPage";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />

      <Route element={<ProtectedRoute />}>
        <Route element={<DashboardLayout />}>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/evidence" element={<EvidenceExplorerPage />} />
          <Route path="/scans" element={<ScanHistoryPage />} />
          <Route path="/scans/:scanId" element={<ScanResultPage />} />
          <Route path="/settings" element={<SettingsPage />} />

          <Route path="/website-scanner" element={<WebsiteScannerPage />} />
          <Route
            path="/browser-monitoring"
            element={
              <PlannedModulePage
                title="Browser Monitoring (Extension)"
                milestone="M3"
                description="Chromium Manifest V3 extension for active-tab privacy visibility and user-controlled cookie/storage deletion."
                plannedCapabilities={[
                  "Real-time inspection via chrome.cookies, chrome.storage, chrome.tabs, and supported webRequest hooks.",
                  "User-confirmed cookie deletion and website storage clearing.",
                  "Opt-in consent-gated synchronization with your PRIVACYLENS workspace.",
                ]}
                honestLimitations="Manifest V3 restricts full request interception in consumer browsers and only transmits findings when BROWSER_DATA_SYNC consent is granted."
              />
            }
          />
          <Route path="/mobile-analyzer" element={<MobileAnalyzerPage />} />
          <Route path="/mobile-analyzer/:analysisId" element={<MobileAnalyzerPage />} />
          <Route
            path="/trackers"
            element={
              <PlannedModulePage
                title="Tracker Intelligence"
                milestone="M2 / M6"
                description="Sourced registry of analytics, advertising, session replay, and functional third-party domains."
                plannedCapabilities={[
                  "Domain-to-provider mapping with evidence source and reliability rating.",
                  "Deterministic classification rules separating functional CDNs from tracking services.",
                ]}
                honestLimitations="Unknown domains remain labeled UNKNOWN until supported by reliable evidence."
              />
            }
          />
          <Route
            path="/privacy-policies"
            element={
              <PlannedModulePage
                title="Privacy Policy Intelligence"
                milestone="M5"
                description="NLP extraction across 15 privacy disclosure categories with verbatim citations."
                plannedCapabilities={[
                  "URL, pasted text, and supported document ingestion.",
                  "Extraction of personal, location, device, financial, health, cookie, sharing, retention, and deletion clauses.",
                  "Preserved source quotes and paragraph locations for user verification.",
                ]}
                honestLimitations="Policy declarations represent what an organization states (DECLARED) and are kept strictly separate from technical observations."
              />
            }
          />
          <Route
            path="/assistant"
            element={
              <PlannedModulePage
                title="AI Privacy Assistant"
                milestone="M6"
                description="Evidence-grounded assistant explaining cookies, permissions, trackers, and policy disclosures."
                plannedCapabilities={[
                  "Answers grounded strictly in database evidence records and policy citations.",
                  "Provider-independent LLM adapter gated by explicit EXTERNAL_AI_PROCESSING consent.",
                ]}
                honestLimitations="External LLM inference will remain disabled unless you explicitly grant EXTERNAL_AI_PROCESSING consent in Settings."
              />
            }
          />
          <Route
            path="/privacy-management"
            element={
              <PlannedModulePage
                title="Privacy Management"
                milestone="M7"
                description="Practical browser controls, Android permission revocation guides, and data rights request templates."
                plannedCapabilities={[
                  "Data deletion, data access, and consent withdrawal request generation.",
                  "Provider contact guidance and user-managed request status tracking.",
                  "Step-by-step Android permission revocation instructions.",
                ]}
                honestLimitations="PRIVACYLENS cannot directly delete personal data stored on external third-party servers; requests must be submitted to the respective provider."
              />
            }
          />
        </Route>
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <BrowserRouter>
            <AppRoutes />
          </BrowserRouter>
        </AuthProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

export default App;
