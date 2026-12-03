export type TargetType = "WEBSITE" | "MOBILE_APPLICATION";
export type Platform = "WEB" | "BROWSER" | "ANDROID" | "IOS" | "UNKNOWN";
export type EvidenceType = "OBSERVED" | "DECLARED" | "INFERRED" | "UNKNOWN";
export type ConsentCategory =
  | "BROWSER_DATA_SYNC"
  | "EXTERNAL_AI_PROCESSING"
  | "OPTIONAL_ANALYTICS"
  | "OPTIONAL_DATA_COLLECTION";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
  is_active: boolean;
  retention_days: number;
  created_at: string;
  updated_at: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in_seconds: number;
  user: User;
}

export interface ConsentPreference {
  category: ConsentCategory;
  granted: boolean;
  policy_version: string;
  purpose: string;
  decided_at: string | null;
}

export interface ConsentHistoryItem {
  id: string;
  category: ConsentCategory;
  granted: boolean;
  policy_version: string;
  purpose: string;
  recorded_at: string;
}

export interface EvidenceRecord {
  id: string;
  user_id: string;
  scan_id: string | null;
  target_type: TargetType;
  target_id: string;
  platform: Platform;
  evidence_category: string;
  evidence_type: EvidenceType;
  title: string;
  description: string;
  observed_value: unknown;
  normalized_value: string;
  source: string;
  source_reference: string;
  detection_method: string;
  confidence: number;
  observed_at: string;
  created_at: string;
  additional_metadata: Record<string, unknown>;
}

export interface EvidenceCreateInput {
  target_type: TargetType;
  target_id: string;
  platform: Platform;
  evidence_category: string;
  evidence_type: EvidenceType;
  title: string;
  description: string;
  observed_value: unknown;
  normalized_value: string;
  source: string;
  source_reference: string;
  detection_method: string;
  confidence: number;
  observed_at: string;
  additional_metadata?: Record<string, unknown>;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface WebsiteTarget {
  id: string;
  user_id: string;
  url: string;
  domain: string;
  normalized_origin: string;
  title: string | null;
  created_at: string;
  updated_at: string;
}

export interface MobileAppTarget {
  id: string;
  user_id: string;
  package_name: string;
  app_name: string | null;
  platform: string;
  version_name: string | null;
  version_code: number | null;
  created_at: string;
  updated_at: string;
}

export interface ScanRecord {
  id: string;
  user_id: string;
  target_type: TargetType;
  target_id: string;
  scan_type: string;
  status: string;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  summary_metrics: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  website_domain?: string | null;
  website_url?: string | null;
}

export interface CookieObservation {
  id: string;
  scan_id: string;
  website_id: string;
  name: string;
  domain: string;
  path: string | null;
  expires_at: string | null;
  is_secure: boolean | null;
  is_http_only: boolean | null;
  same_site: string | null;
  party_type: string;
  persistence_type: string;
  known_provider: string | null;
  purpose: string | null;
  classification_basis: string | null;
}

export interface StorageObservation {
  id: string;
  scan_id: string;
  website_id: string;
  storage_type: string;
  origin: string;
  key_name: string;
  value_length: number;
  value_classification: string;
  is_accessible: boolean;
}

export interface NetworkObservation {
  id: string;
  scan_id: string;
  website_id: string | null;
  request_url: string;
  destination_domain: string;
  resource_type: string;
  http_method: string;
  status_code: number | null;
  is_third_party: boolean;
  party_type: string | null;
  category: string;
}

export interface TrackerAssessment {
  id: string;
  evidence_type: EvidenceType;
  classification_status: "known_tracker" | "known_provider" | "unknown" | "not_assessed" | string;
  observed_hostname: string | null;
  normalized_hostname: string | null;
  observation_type: string | null;
  party_type: string | null;
  matched_provider: string | null;
  matched_category: string | null;
  detection_method: string;
  confidence: number;
  confidence_basis: string | null;
  dataset_version: string | null;
  source_reference: string;
  observation_reference: string | null;
  observed_at: string;
  personal_data_transmission: string;
  malicious_assessment: string;
}

export interface DashboardOverview {
  total_websites: number;
  total_mobile_apps: number;
  total_scans: number;
  total_evidence_records: number;
  evidence_by_type: Record<EvidenceType, number>;
  recent_evidence: EvidenceRecord[];
  recent_scans: Array<{
    id: string;
    target_type: string;
    target_id: string;
    scan_type: string;
    status: string;
    created_at: string;
    completed_at?: string | null;
    website_domain?: string | null;
    known_tracker_count?: number;
    cookie_count?: number;
  }>;
}

export interface ApkAnalysisWarning {
  code: string;
  message: string;
}

export interface ApkAnalysisCreated {
  id: string;
  status: string;
  package_name: string | null;
  application_name: string | null;
  version_name: string | null;
  version_code: string | null;
  sha256: string;
  permission_count: number;
  sdk_match_count: number;
  coverage: string;
  warnings: ApkAnalysisWarning[];
}

export interface ApkAnalysisListItem {
  id: string;
  status: string;
  package_name: string | null;
  application_name: string | null;
  version_name: string | null;
  version_code: string | null;
  created_at: string;
  permission_count: number;
  sdk_match_count: number;
  coverage: string;
}

export interface ApkAnalysisDetail extends ApkAnalysisCreated {
  mobile_app_id: string | null;
  file_size_bytes: number;
  dex_status: string;
  dex_coverage: string;
  classes_examined: number;
  permission_catalog_version: string;
  sdk_catalog_version: string;
  limitations: Record<string, string>;
  manifest_summary: Record<string, unknown>;
  error_code: string | null;
  error_message: string | null;
  created_at: string;
  completed_at: string;
  unclassified_classes_examined: number | null;
  unclassified_classes_unmatched: number | null;
}

export interface ApkPermissionFinding {
  id: string;
  permission_name: string;
  manifest_element: string;
  max_sdk_version: string | null;
  catalog_status: string;
  description: string | null;
  category: string | null;
  protection_level: string | null;
  privacy_relevance: string | null;
  documentation_reference: string | null;
  catalog_version: string;
  evidence_type: string;
  runtime_grant: string;
  runtime_use: string;
  evidence_id: string | null;
}

export interface ApkSdkFinding {
  id: string;
  sdk_id: string | null;
  display_name: string;
  vendor: string | null;
  category: string | null;
  matched_prefixes: string[];
  supporting_classes: string[];
  documentation_url: string | null;
  catalog_version: string;
  detection_method: string;
  confidence: number;
  coverage: string;
  evidence_type: string;
  evidence_id: string | null;
}

export interface ApkEvidenceItem {
  id: string;
  user_id: string;
  scan_id: string | null;
  target_type: string;
  target_id: string;
  platform: string;
  evidence_category: string;
  evidence_type: EvidenceType;
  title: string;
  description: string;
  observed_value: unknown;
  normalized_value: string;
  source: string;
  source_reference: string;
  detection_method: string;
  confidence: number;
  observed_at: string;
  created_at: string;
  additional_metadata: Record<string, unknown>;
}

export interface SystemInfo {
  app_name: string;
  version: string;
  environment: string;
  api_prefix: string;
  modules: Array<{
    module: string;
    status: string;
    milestone: string;
  }>;
}
