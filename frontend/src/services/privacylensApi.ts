import { apiRequest } from "./apiClient";
import type {
  ConsentCategory,
  ConsentHistoryItem,
  ConsentPreference,
  DashboardOverview,
  EvidenceCreateInput,
  EvidenceRecord,
  EvidenceType,
  MobileAppTarget,
  PaginatedResponse,
  Platform,
  ApkAnalysisCreated,
  ApkAnalysisDetail,
  ApkAnalysisListItem,
  ApkEvidenceItem,
  ApkPermissionFinding,
  ApkSdkFinding,
  CookieObservation,
  NetworkObservation,
  ScanRecord,
  StorageObservation,
  TrackerAssessment,
  SystemInfo,
  TargetType,
  TokenResponse,
  User,
  WebsiteTarget,
} from "../types/api";

export interface EvidenceFilters {
  target_type?: TargetType | "";
  platform?: Platform | "";
  evidence_type?: EvidenceType | "";
  evidence_category?: string;
  date_from?: string;
  date_to?: string;
  page?: number;
  page_size?: number;
}

export const privacylensApi = {
  register: (body: { email: string; password: string; full_name: string }) =>
    apiRequest<TokenResponse>("/auth/register", {
      method: "POST",
      body: JSON.stringify(body),
      skipAuth: true,
    }),

  login: (body: { email: string; password: string }) =>
    apiRequest<TokenResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify(body),
      skipAuth: true,
    }),

  logout: (refreshToken: string | null) =>
    apiRequest<void>("/auth/logout", {
      method: "POST",
      body: JSON.stringify({ refresh_token: refreshToken }),
    }),

  getMe: () => apiRequest<User>("/auth/me"),

  updateProfile: (body: { full_name?: string; retention_days?: number }) =>
    apiRequest<User>("/users/me", {
      method: "PATCH",
      body: JSON.stringify(body),
    }),

  deleteAccount: () =>
    apiRequest<void>("/users/me", {
      method: "DELETE",
    }),

  getConsents: () => apiRequest<ConsentPreference[]>("/auth/consents"),

  getConsentHistory: () => apiRequest<ConsentHistoryItem[]>("/auth/consents/history"),

  updateConsent: (
    category: ConsentCategory,
    body: { granted: boolean; policy_version?: string }
  ) =>
    apiRequest<ConsentPreference>(`/auth/consents/${category}`, {
      method: "PUT",
      body: JSON.stringify({
        granted: body.granted,
        policy_version: body.policy_version ?? "1.0",
      }),
    }),

  getDashboardOverview: () => apiRequest<DashboardOverview>("/dashboard/overview"),

  getSystemInfo: () => apiRequest<SystemInfo>("/system/info", { skipAuth: true }),

  listWebsites: (page = 1, pageSize = 50) =>
    apiRequest<PaginatedResponse<WebsiteTarget>>(`/websites?page=${page}&page_size=${pageSize}`),

  createWebsite: (body: { url: string; title?: string }) =>
    apiRequest<WebsiteTarget>("/websites", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  listMobileApps: (page = 1, pageSize = 50) =>
    apiRequest<PaginatedResponse<MobileAppTarget>>(
      `/mobile/apps?page=${page}&page_size=${pageSize}`
    ),

  createMobileApp: (body: {
    package_name: string;
    app_name?: string;
    version_name?: string;
  }) =>
    apiRequest<MobileAppTarget>("/mobile/apps", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  listEvidence: (filters: EvidenceFilters = {}) => {
    const params = new URLSearchParams();
    if (filters.target_type) params.set("target_type", filters.target_type);
    if (filters.platform) params.set("platform", filters.platform);
    if (filters.evidence_type) params.set("evidence_type", filters.evidence_type);
    if (filters.evidence_category) params.set("evidence_category", filters.evidence_category);
    if (filters.date_from) params.set("date_from", filters.date_from);
    if (filters.date_to) params.set("date_to", filters.date_to);
    params.set("page", String(filters.page ?? 1));
    params.set("page_size", String(filters.page_size ?? 15));
    return apiRequest<PaginatedResponse<EvidenceRecord>>(`/evidence?${params.toString()}`);
  },

  getEvidence: (evidenceId: string) => apiRequest<EvidenceRecord>(`/evidence/${evidenceId}`),

  createEvidence: (body: EvidenceCreateInput) =>
    apiRequest<EvidenceRecord>("/evidence", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  listScans: (page = 1, pageSize = 20) =>
    apiRequest<PaginatedResponse<ScanRecord>>(`/scans?page=${page}&page_size=${pageSize}`),

  startWebsiteScan: (url: string) =>
    apiRequest<ScanRecord>("/scans", {
      method: "POST",
      body: JSON.stringify({ url }),
    }),

  getScan: (scanId: string) => apiRequest<ScanRecord>(`/scans/${scanId}`),

  listScanCookies: (scanId: string, page = 1, pageSize = 20) =>
    apiRequest<PaginatedResponse<CookieObservation>>(
      `/scans/${scanId}/cookies?page=${page}&page_size=${pageSize}`
    ),

  listScanStorage: (scanId: string, page = 1, pageSize = 20) =>
    apiRequest<PaginatedResponse<StorageObservation>>(
      `/scans/${scanId}/storage?page=${page}&page_size=${pageSize}`
    ),

  listScanNetwork: (scanId: string, page = 1, pageSize = 20) =>
    apiRequest<PaginatedResponse<NetworkObservation>>(
      `/scans/${scanId}/network?page=${page}&page_size=${pageSize}`
    ),

  listScanResources: (scanId: string, page = 1, pageSize = 20) =>
    apiRequest<PaginatedResponse<NetworkObservation>>(
      `/scans/${scanId}/resources?page=${page}&page_size=${pageSize}`
    ),

  listScanAssessments: (scanId: string, page = 1, pageSize = 20) =>
    apiRequest<PaginatedResponse<TrackerAssessment>>(
      `/scans/${scanId}/assessments?page=${page}&page_size=${pageSize}`
    ),

  listScanEvidence: (scanId: string, page = 1, pageSize = 20) =>
    apiRequest<PaginatedResponse<EvidenceRecord>>(
      `/scans/${scanId}/evidence?page=${page}&page_size=${pageSize}`
    ),

  createApkAnalysis: (file: File) => {
    const body = new FormData();
    body.append("file", file);
    return apiRequest<ApkAnalysisCreated>("/mobile/apk-analyses", {
      method: "POST",
      body,
    });
  },

  listApkAnalyses: (page = 1, pageSize = 10) =>
    apiRequest<PaginatedResponse<ApkAnalysisListItem>>(
      `/mobile/apk-analyses?page=${page}&page_size=${pageSize}`
    ),

  getApkAnalysis: (analysisId: string) =>
    apiRequest<ApkAnalysisDetail>(`/mobile/apk-analyses/${analysisId}`),

  listApkPermissions: (analysisId: string) =>
    apiRequest<{ items: ApkPermissionFinding[] }>(`/mobile/apk-analyses/${analysisId}/permissions`),

  listApkSdks: (analysisId: string) =>
    apiRequest<{ items: ApkSdkFinding[] }>(`/mobile/apk-analyses/${analysisId}/sdks`),

  listApkEvidence: (analysisId: string) =>
    apiRequest<{ items: ApkEvidenceItem[] }>(`/mobile/apk-analyses/${analysisId}/evidence`),
};
