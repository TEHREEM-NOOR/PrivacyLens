import type { ReactNode } from "react";
import { EvidenceTypeBadge } from "./EvidenceTypeBadge";
import type {
  ApkAnalysisDetail,
  ApkEvidenceItem,
  ApkPermissionFinding,
  ApkSdkFinding,
  EvidenceType,
} from "../types/api";

const STATUS_COPY: Record<string, { label: string; description: string }> = {
  COMPLETED: {
    label: "Completed",
    description:
      "The static analysis finished within its DEX limits. A completed result does not mean the application is safe, and it does not establish runtime behavior.",
  },
  PARTIALLY_COMPLETED: {
    label: "Partially completed",
    description:
      "Some findings were stored, and coverage is incomplete. This is not a fully completed analysis. Unread classes and files are outside this result.",
  },
  FAILED: {
    label: "Failed",
    description: "The manifest could not be parsed. This is not a completed analysis.",
  },
  BLOCKED: {
    label: "Blocked",
    description: "The analysis was blocked before it could finish.",
  },
  PENDING: {
    label: "Pending",
    description: "The analysis is waiting to start.",
  },
  RUNNING: {
    label: "Running",
    description: "The analysis is still running.",
  },
};

const LIMITATION_LABELS: Record<string, string> = {
  runtime_permission_grants: "Runtime permission grants",
  permission_use: "Permission use",
  personal_data_collection: "Personal-data collection",
  personal_data_transmission: "Personal-data transmission",
  sdk_initialized: "SDK initialization",
  sdk_executed: "SDK execution",
  vendor_receipt: "Vendor receipt",
  apk_signature_validity: "APK signature validity",
  certificate_trust: "Certificate trust",
  processing: "Processing",
};

const COMPONENT_GROUPS = [
  ["Activities", "activities"],
  ["Activity aliases", "activity aliases"],
  ["Services", "services"],
  ["Receivers", "receivers"],
  ["Providers", "providers"],
  ["Intent filters", "intent filters"],
] as const;

function statusTone(status: string): string {
  if (status === "FAILED" || status === "BLOCKED") {
    return "border-rose-200 bg-rose-50 text-rose-800 dark:border-rose-900 dark:bg-rose-950/50 dark:text-rose-200";
  }
  if (status === "PARTIALLY_COMPLETED") {
    return "border-amber-200 bg-amber-50 text-amber-900 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-100";
  }
  if (status === "COMPLETED") {
    return "border-indigo-200 bg-indigo-50 text-indigo-900 dark:border-indigo-900 dark:bg-indigo-950/40 dark:text-indigo-100";
  }
  return "border-slate-200 bg-slate-50 text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100";
}

function humanState(value: string | null | undefined): string {
  if (value === null || value === undefined || value === "") return "Unavailable";
  if (value === "not_established") return "Not established";
  if (value === "not_assessed") return "Not assessed";
  if (value === "not_available") return "Not available";
  if (value === "unavailable") return "Unavailable";
  if (value === "unknown") return "Unknown";
  if (value === "partial") return "Partial";
  if (value === "complete") return "Complete";
  if (value === "failed") return "Failed";
  if (value === "synchronous") return "Synchronous";
  return value;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "Unavailable";
  if (bytes < 1024) return `${bytes} bytes`;
  const mib = bytes / (1024 * 1024);
  return `${bytes} bytes (${mib.toFixed(2)} MiB)`;
}

function textOrUnavailable(value: string | number | null | undefined): string {
  if (value === null || value === undefined || value === "") return "Unavailable";
  return String(value);
}

function extractedText(summary: Record<string, unknown>, key: string): string {
  const raw = summary[key];
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return "Unavailable";
  const field = raw as { availability?: unknown; value?: unknown };
  const availability = typeof field.availability === "string" ? field.availability : "";
  if (availability === "present" && (typeof field.value === "string" || typeof field.value === "number")) {
    const text = String(field.value).trim();
    return text || "Unavailable";
  }
  if (availability === "unresolved") {
    return typeof field.value === "string" && field.value ? `Unresolved (${field.value})` : "Unresolved";
  }
  if (availability === "absent") return "Unavailable";
  return "Unavailable";
}

function plainSummaryValue(summary: Record<string, unknown>, key: string): string {
  const raw = summary[key];
  if (raw === null || raw === undefined || raw === "") return "Unavailable";
  if (typeof raw === "string" || typeof raw === "number") return humanState(String(raw));
  if (Array.isArray(raw)) {
    const items = raw.filter((item) => typeof item === "string" || typeof item === "number").map(String);
    return items.length ? items.join(", ") : "None recorded";
  }
  return "Unavailable";
}

function httpsHref(value: string | null): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== "https:") return null;
    return url.toString();
  } catch {
    return null;
  }
}

function DocLink({ value }: { value: string | null }) {
  const href = httpsHref(value);
  if (!value) return <span>Unavailable</span>;
  if (!href) return <span className="break-all">{value}</span>;
  return (
    <a href={href} target="_blank" rel="noreferrer" className="break-all text-indigo-600 hover:underline dark:text-indigo-400">
      {href}
    </a>
  );
}

function Panel({
  title,
  description,
  children,
  label,
}: {
  title: string;
  description?: string;
  children: ReactNode;
  label: string;
}) {
  return (
    <section
      aria-label={label}
      className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
    >
      <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">{title}</h2>
      {description && <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{description}</p>}
      <div className="mt-4">{children}</div>
    </section>
  );
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-xs text-slate-500 dark:text-slate-400">{label}</dt>
      <dd className="mt-0.5 break-all text-sm font-medium">{value}</dd>
    </div>
  );
}

function versionText(detail: ApkAnalysisDetail): string {
  const name = detail.version_name?.trim();
  const code = detail.version_code?.trim();
  if (name && code) return `${name} (${code})`;
  if (name) return name;
  if (code) return code;
  return "Unavailable";
}

function isEvidenceType(value: string): value is EvidenceType {
  return value === "OBSERVED" || value === "DECLARED" || value === "INFERRED" || value === "UNKNOWN";
}

export function ApkAnalysisView({
  detail,
  permissions,
  sdks,
  evidence,
  permissionsError,
  sdksError,
  evidenceError,
}: {
  detail: ApkAnalysisDetail;
  permissions: ApkPermissionFinding[] | undefined;
  sdks: ApkSdkFinding[] | undefined;
  evidence: ApkEvidenceItem[] | undefined;
  permissionsError: boolean;
  sdksError: boolean;
  evidenceError: boolean;
}) {
  const status = STATUS_COPY[detail.status] ?? {
    label: detail.status || "Unavailable",
    description: "This status is not one of the known analysis states.",
  };
  const summary = detail.manifest_summary ?? {};
  const warnings = detail.warnings ?? [];
  const limitations = detail.limitations ?? {};
  const componentCount = summary.component_count;

  return (
    <div className="space-y-6">
      <section
        aria-label="Analysis status"
        data-testid="analysis-status"
        data-status={detail.status}
        className={`rounded-xl border p-5 ${statusTone(detail.status)}`}
      >
        <h2 className="text-sm font-semibold uppercase tracking-wider">Analysis status</h2>
        <p className="mt-2 text-lg font-semibold">
          <span data-testid="analysis-status-label">{status.label}</span>
          <span className="ml-2 font-mono text-xs">{detail.status}</span>
        </p>
        <p className="mt-1 text-sm">{status.description}</p>
        <p className="mt-2 text-sm">Coverage: {humanState(detail.coverage)}</p>
      </section>

      <Panel label="Application overview" title="Application overview">
        <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <Fact label="Package name" value={textOrUnavailable(detail.package_name)} />
          <Fact label="Application name" value={textOrUnavailable(detail.application_name)} />
          <Fact label="Version" value={versionText(detail)} />
          <Fact label="SHA-256" value={textOrUnavailable(detail.sha256)} />
          <Fact label="File size" value={formatBytes(detail.file_size_bytes)} />
          <Fact label="Analyzed at" value={detail.created_at ? new Date(detail.created_at).toLocaleString() : "Unavailable"} />
          <Fact label="Permission count" value={String(detail.permission_count)} />
          <Fact label="SDK match count" value={String(detail.sdk_match_count)} />
          <Fact label="DEX status" value={humanState(detail.dex_status)} />
          <Fact label="DEX coverage" value={humanState(detail.dex_coverage)} />
          <Fact label="Classes examined" value={String(detail.classes_examined)} />
          <Fact label="Permission catalog" value={textOrUnavailable(detail.permission_catalog_version)} />
          <Fact label="SDK catalog" value={textOrUnavailable(detail.sdk_catalog_version)} />
        </dl>
      </Panel>

      <Panel
        label="Manifest information"
        title="Manifest information"
        description="Values are shown as text from the stored summary. Missing fields stay unavailable."
      >
        <dl className="grid gap-3 sm:grid-cols-2">
          <Fact label="Package name" value={extractedText(summary, "package_name")} />
          <Fact label="Version name" value={extractedText(summary, "version_name")} />
          <Fact label="Version code" value={extractedText(summary, "version_code")} />
          <Fact label="Minimum SDK" value={extractedText(summary, "min_sdk_version")} />
          <Fact label="Target SDK" value={extractedText(summary, "target_sdk_version")} />
          <Fact label="Application label" value={extractedText(summary, "application_label")} />
          <Fact label="Resolved application name" value={extractedText(summary, "resolved_application_name")} />
          <Fact
            label="Component count"
            value={typeof componentCount === "number" ? String(componentCount) : "Unavailable"}
          />
          <Fact label="Certificate status" value={plainSummaryValue(summary, "certificate_status")} />
          <Fact label="Signature blocks" value={plainSummaryValue(summary, "signature_blocks_present")} />
          <Fact label="Signature verification" value={plainSummaryValue(summary, "apk_signature_verification")} />
          <Fact label="Certificate trust" value={plainSummaryValue(summary, "certificate_trust")} />
        </dl>
        <div className="mt-4 space-y-2">
          {COMPONENT_GROUPS.map(([title, name]) => (
            <details key={title} className="rounded-lg border border-slate-200 px-3 py-2 dark:border-slate-800">
              <summary className="cursor-pointer text-sm font-medium">{title}</summary>
              <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
                Unavailable. The stored analysis summary does not include individual {name}.
              </p>
            </details>
          ))}
        </div>
      </Panel>

      <Panel
        label="Declared permissions"
        title="Declared permissions"
        description="A declared permission does not mean it was granted at runtime or used. Runtime grant and runtime use stay not established unless the API reports another state."
      >
        {permissionsError ? (
          <p role="alert" className="text-sm text-rose-700 dark:text-rose-300">
            Permission findings could not be loaded.
          </p>
        ) : !permissions ? (
          <p className="text-sm text-slate-500">Loading permission findings...</p>
        ) : permissions.length === 0 ? (
          <p className="text-sm text-slate-500">No permission declarations were stored for this analysis.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
              <thead className="text-xs uppercase text-slate-500">
                <tr>
                  <th className="px-2 py-2">Permission</th>
                  <th className="px-2 py-2">Catalog</th>
                  <th className="px-2 py-2">Category</th>
                  <th className="px-2 py-2">Protection</th>
                  <th className="px-2 py-2">Runtime</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {permissions.map((item) => (
                  <tr key={item.id}>
                    <td className="px-2 py-3 align-top">
                      <div className="break-all font-medium">{item.permission_name}</div>
                      <p className="mt-1 max-w-md text-xs text-slate-500 dark:text-slate-400">
                        {item.description ?? "Unavailable"}
                      </p>
                      {item.privacy_relevance && (
                        <p className="mt-1 max-w-md text-xs text-slate-500 dark:text-slate-400">{item.privacy_relevance}</p>
                      )}
                      <div className="mt-1 text-xs">
                        <DocLink value={item.documentation_reference} />
                      </div>
                    </td>
                    <td className="px-2 py-3 align-top text-xs">
                      {item.catalog_status === "unknown" ? "Unknown permission" : "Catalog match"}
                      <div className="mt-1 text-slate-500">{item.catalog_version}</div>
                    </td>
                    <td className="px-2 py-3 align-top text-xs">{textOrUnavailable(item.category)}</td>
                    <td className="px-2 py-3 align-top text-xs">{textOrUnavailable(item.protection_level)}</td>
                    <td className="px-2 py-3 align-top text-xs">
                      <div>Grant: {humanState(item.runtime_grant)}</div>
                      <div>Use: {humanState(item.runtime_use)}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel
        label="SDK findings"
        title="SDK findings"
        description="A DEX class-prefix match means matching classes were present in the DEX data that was read. It does not prove initialization, execution, collection, transmission, or vendor receipt."
      >
        {sdksError ? (
          <p role="alert" className="text-sm text-rose-700 dark:text-rose-300">
            SDK findings could not be loaded.
          </p>
        ) : !sdks ? (
          <p className="text-sm text-slate-500">Loading SDK findings...</p>
        ) : sdks.length === 0 ? (
          <p className="text-sm text-slate-500">No SDK catalog matches were stored for this analysis.</p>
        ) : (
          <ul className="space-y-3">
            {sdks.map((item) => (
              <li key={item.id} className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{item.display_name}</span>
                  {isEvidenceType(item.evidence_type) && <EvidenceTypeBadge type={item.evidence_type} />}
                </div>
                <dl className="mt-2 grid gap-2 text-xs sm:grid-cols-2">
                  <Fact label="Vendor" value={textOrUnavailable(item.vendor)} />
                  <Fact label="Catalog" value={textOrUnavailable(item.catalog_version)} />
                  <Fact label="Detection method" value={textOrUnavailable(item.detection_method)} />
                  <Fact label="Confidence" value={Number.isFinite(item.confidence) ? String(item.confidence) : "Unavailable"} />
                  <Fact label="Coverage" value={humanState(item.coverage)} />
                  <Fact label="Category" value={textOrUnavailable(item.category)} />
                </dl>
                <div className="mt-2 text-xs">
                  <div className="text-slate-500">Supporting classes</div>
                  {item.supporting_classes.length === 0 ? (
                    <p>Unavailable</p>
                  ) : (
                    <ul className="mt-1 space-y-1 font-mono">
                      {item.supporting_classes.map((name) => (
                        <li key={name} className="break-all">
                          {name}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <div className="mt-2 text-xs">
                  <DocLink value={item.documentation_url} />
                </div>
              </li>
            ))}
          </ul>
        )}
        <div className="mt-4 rounded-lg border border-dashed border-slate-300 p-3 text-sm dark:border-slate-700">
          <h3 className="font-medium">Unclassified code</h3>
          {detail.unclassified_classes_examined === null && detail.unclassified_classes_unmatched === null ? (
            <p className="mt-1 text-slate-600 dark:text-slate-400">
              No unclassified-code summary was stored for this analysis.
            </p>
          ) : (
            <p className="mt-1 text-slate-600 dark:text-slate-400">
              {detail.unclassified_classes_unmatched ?? "Unavailable"} of{" "}
              {detail.unclassified_classes_examined ?? "Unavailable"} examined classes were not matched to the SDK
              catalog. Unmatched classes are not labeled malicious and are not a confirmed SDK.
            </p>
          )}
        </div>
      </Panel>

      <Panel label="Warnings and limitations" title="Warnings and limitations">
        <div className="space-y-4">
          <div>
            <h3 className="text-xs font-semibold uppercase text-slate-500">Warnings</h3>
            {warnings.length === 0 ? (
              <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">No warnings were stored.</p>
            ) : (
              <ul className="mt-2 space-y-2">
                {warnings.map((warning) => (
                  <li key={`${warning.code}-${warning.message}`} className="text-sm">
                    <span className="font-mono text-xs">{warning.code}</span>
                    <span className="mt-0.5 block">{warning.message}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div>
            <h3 className="text-xs font-semibold uppercase text-slate-500">Limitations</h3>
            {Object.keys(limitations).length === 0 ? (
              <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">No limitations were stored.</p>
            ) : (
              <dl className="mt-2 grid gap-2 sm:grid-cols-2">
                {Object.entries(limitations).map(([key, value]) => (
                  <Fact key={key} label={LIMITATION_LABELS[key] ?? key} value={humanState(value)} />
                ))}
              </dl>
            )}
          </div>
          {(detail.error_code || detail.error_message) && (
            <div>
              <h3 className="text-xs font-semibold uppercase text-slate-500">Parser message</h3>
              <p className="mt-1 text-sm">{detail.error_message || "Unavailable"}</p>
              {detail.error_code && <p className="font-mono text-xs text-slate-500">{detail.error_code}</p>}
            </div>
          )}
        </div>
      </Panel>

      <Panel
        label="Evidence"
        title="Evidence"
        description="Evidence types are shown as stored. File hash is OBSERVED, declarations are DECLARED, SDK matches are INFERRED, and an unclassified-code summary is UNKNOWN."
      >
        {evidenceError ? (
          <p role="alert" className="text-sm text-rose-700 dark:text-rose-300">
            Evidence could not be loaded.
          </p>
        ) : !evidence ? (
          <p className="text-sm text-slate-500">Loading evidence...</p>
        ) : evidence.length === 0 ? (
          <p className="text-sm text-slate-500">No evidence records were stored for this analysis.</p>
        ) : (
          <ul className="space-y-3">
            {evidence.map((item) => (
              <li key={item.id} className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{item.title}</span>
                  {isEvidenceType(item.evidence_type) ? (
                    <EvidenceTypeBadge type={item.evidence_type} />
                  ) : (
                    <span className="text-xs">{item.evidence_type}</span>
                  )}
                </div>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{item.description}</p>
                <dl className="mt-2 grid gap-2 text-xs sm:grid-cols-2">
                  <Fact label="Category" value={item.evidence_category} />
                  <Fact label="Source" value={item.source} />
                  <Fact label="Detection method" value={item.detection_method} />
                  <Fact label="Confidence" value={String(item.confidence)} />
                  <Fact label="Observed" value={new Date(item.observed_at).toLocaleString()} />
                  <Fact label="Normalized value" value={item.normalized_value} />
                </dl>
                <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-slate-50 p-2 font-mono text-[11px] text-slate-700 dark:bg-slate-950 dark:text-slate-300">
                  {JSON.stringify({ observed_value: item.observed_value, additional_metadata: item.additional_metadata })}
                </pre>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
