import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link, useParams } from "react-router-dom";
import { EvidenceTypeBadge } from "../components/EvidenceTypeBadge";
import { privacylensApi } from "../services/privacylensApi";
import type { EvidenceType, TrackerAssessment } from "../types/api";

function flagLabel(value: boolean | null): string {
  if (value === true) return "Yes";
  if (value === false) return "No";
  return "Not observed";
}

function classificationLabel(status: string): string {
  if (status === "known_tracker") return "Known tracker";
  if (status === "known_provider") return "Known provider";
  if (status === "not_assessed") return "Not assessed";
  return "Unknown domain";
}

function Section({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
      <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
        {title}
      </h2>
      {description && (
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{description}</p>
      )}
      <div className="mt-4 overflow-x-auto">{children}</div>
    </section>
  );
}

function EmptyRow({ children }: { children: string }) {
  return <p className="text-sm text-slate-500 dark:text-slate-400">{children}</p>;
}

export function ScanResultPage() {
  const { scanId = "" } = useParams();
  const scanQuery = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => privacylensApi.getScan(scanId),
    enabled: Boolean(scanId),
  });
  const cookiesQuery = useQuery({
    queryKey: ["scan", scanId, "cookies"],
    queryFn: () => privacylensApi.listScanCookies(scanId, 1, 50),
    enabled: Boolean(scanId),
  });
  const storageQuery = useQuery({
    queryKey: ["scan", scanId, "storage"],
    queryFn: () => privacylensApi.listScanStorage(scanId, 1, 50),
    enabled: Boolean(scanId),
  });
  const networkQuery = useQuery({
    queryKey: ["scan", scanId, "network"],
    queryFn: () => privacylensApi.listScanNetwork(scanId, 1, 50),
    enabled: Boolean(scanId),
  });
  const resourcesQuery = useQuery({
    queryKey: ["scan", scanId, "resources"],
    queryFn: () => privacylensApi.listScanResources(scanId, 1, 50),
    enabled: Boolean(scanId),
  });
  const assessmentsQuery = useQuery({
    queryKey: ["scan", scanId, "assessments"],
    queryFn: () => privacylensApi.listScanAssessments(scanId, 1, 50),
    enabled: Boolean(scanId),
  });
  const evidenceQuery = useQuery({
    queryKey: ["scan", scanId, "evidence"],
    queryFn: () => privacylensApi.listScanEvidence(scanId, 1, 50),
    enabled: Boolean(scanId),
  });

  if (scanQuery.isLoading) {
    return <p className="text-sm text-slate-500">Loading scan results...</p>;
  }
  if (scanQuery.isError || !scanQuery.data) {
    return (
      <div role="alert" className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-700">
        This scan could not be loaded.
      </div>
    );
  }

  const scan = scanQuery.data;
  const metrics = scan.summary_metrics;
  const assessments = assessmentsQuery.data?.items ?? [];

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold tracking-tight">Scan results</h1>
          <p className="mt-1 break-all text-sm text-slate-600 dark:text-slate-400">
            {scan.website_url || scan.website_domain || "Website"}
          </p>
        </div>
        <Link to="/scans" className="text-sm font-medium text-indigo-600 hover:underline">
          Back to history
        </Link>
      </div>

      <Section title="Scan overview">
        <dl className="grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <dt className="text-xs text-slate-500">Status</dt>
            <dd className="font-semibold">{scan.status}</dd>
          </div>
          <div>
            <dt className="text-xs text-slate-500">Website</dt>
            <dd className="break-all font-medium">{scan.website_domain || "Unknown host"}</dd>
          </div>
          <div>
            <dt className="text-xs text-slate-500">Started</dt>
            <dd>{scan.started_at ? new Date(scan.started_at).toLocaleString() : "Not recorded"}</dd>
          </div>
          <div>
            <dt className="text-xs text-slate-500">Completed</dt>
            <dd>{scan.completed_at ? new Date(scan.completed_at).toLocaleString() : "Not recorded"}</dd>
          </div>
        </dl>
        {scan.error_message && (
          <p role="alert" className="mt-4 text-sm text-rose-700 dark:text-rose-300">
            {scan.error_message}
          </p>
        )}
        <p className="mt-4 text-xs text-slate-500">
          Cookies {String(metrics.persisted_cookies ?? metrics.cookie_count ?? 0)}
          {Number(metrics.omitted_cookies ?? 0) > 0
            ? ` (${String(metrics.omitted_cookies)} omitted)`
            : ""}{" "}
          · Storage {String(metrics.persisted_storage ?? metrics.storage_count ?? 0)} · Network{" "}
          {String(metrics.persisted_network ?? metrics.network_count ?? 0)} · Known trackers{" "}
          {String(metrics.known_tracker_count ?? 0)} · Unknown domains{" "}
          {String(metrics.unknown_domain_count ?? 0)}
          {Number(metrics.not_assessed_count ?? 0) > 0
            ? ` · Not assessed ${String(metrics.not_assessed_count)}`
            : ""}
        </p>
      </Section>

      <Section
        title="Cookies"
        description="Observed cookie metadata. A blank Secure or HttpOnly flag was not reported by the browser. The cookie value is not stored."
      >
        {cookiesQuery.isLoading ? (
          <EmptyRow>Loading cookies...</EmptyRow>
        ) : (cookiesQuery.data?.items.length ?? 0) === 0 ? (
          <EmptyRow>No cookie metadata was stored for this scan.</EmptyRow>
        ) : (
          <table className="min-w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-3">Name</th>
                <th className="py-2 pr-3">Domain</th>
                <th className="py-2 pr-3">Party</th>
                <th className="py-2 pr-3">Secure</th>
                <th className="py-2 pr-3">HttpOnly</th>
                <th className="py-2">Matched provider</th>
              </tr>
            </thead>
            <tbody>
              {cookiesQuery.data?.items.map((cookie) => (
                <tr key={cookie.id} className="border-t border-slate-100 dark:border-slate-800">
                  <td className="py-2 pr-3 font-medium">{cookie.name}</td>
                  <td className="break-all py-2 pr-3">{cookie.domain}</td>
                  <td className="py-2 pr-3">{cookie.party_type}</td>
                  <td className="py-2 pr-3">{flagLabel(cookie.is_secure)}</td>
                  <td className="py-2 pr-3">{flagLabel(cookie.is_http_only)}</td>
                  <td className="py-2">{cookie.known_provider || "Not matched"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <Section
        title="Browser storage"
        description="Observed storage keys and value lengths. Stored values are not collected."
      >
        {storageQuery.isLoading ? (
          <EmptyRow>Loading storage...</EmptyRow>
        ) : (storageQuery.data?.items.length ?? 0) === 0 ? (
          <EmptyRow>No storage keys were stored for this scan.</EmptyRow>
        ) : (
          <table className="min-w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Key</th>
                <th className="py-2 pr-3">Origin</th>
                <th className="py-2">Length</th>
              </tr>
            </thead>
            <tbody>
              {storageQuery.data?.items.map((item) => (
                <tr key={item.id} className="border-t border-slate-100 dark:border-slate-800">
                  <td className="py-2 pr-3">{item.storage_type}</td>
                  <td className="break-all py-2 pr-3">{item.key_name}</td>
                  <td className="break-all py-2 pr-3">{item.origin}</td>
                  <td className="py-2">{item.value_length}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <Section
        title="Network observations"
        description="A network request does not show that personal data was transmitted."
      >
        {networkQuery.isLoading ? (
          <EmptyRow>Loading network observations...</EmptyRow>
        ) : (networkQuery.data?.items.length ?? 0) === 0 ? (
          <EmptyRow>No network metadata was stored for this scan.</EmptyRow>
        ) : (
          <table className="min-w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-3">Host</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Party</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Dataset category</th>
              </tr>
            </thead>
            <tbody>
              {networkQuery.data?.items.map((item) => (
                <tr key={item.id} className="border-t border-slate-100 dark:border-slate-800">
                  <td className="break-all py-2 pr-3">{item.destination_domain}</td>
                  <td className="py-2 pr-3">{item.resource_type}</td>
                  <td className="py-2 pr-3">{item.party_type || "unknown"}</td>
                  <td className="py-2 pr-3">{item.status_code ?? "Not observed"}</td>
                  <td className="py-2">{item.category === "unknown" ? "Unknown" : item.category}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <Section
        title="External scripts and resources"
        description="A script URL is an observed load. It is not a maliciousness finding."
      >
        {(resourcesQuery.data?.items.length ?? 0) === 0 ? (
          <EmptyRow>No external scripts or resources were stored for this scan.</EmptyRow>
        ) : (
          <ul className="space-y-2 text-sm">
            {resourcesQuery.data?.items.map((item) => (
              <li key={item.id} className="break-all">
                <span className="font-medium">{item.destination_domain}</span>
                <span className="text-slate-500"> · {item.resource_type}</span>
                <div className="text-xs text-slate-500">{item.request_url}</div>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section
        title="Tracker and provider assessments"
        description="Unknown domains are not confirmed trackers. A dataset match is an inference, not a measurement of tracking."
      >
        {assessments.length === 0 ? (
          <EmptyRow>No tracker assessments were stored for this scan.</EmptyRow>
        ) : (
          <table className="min-w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2 pr-3">Host</th>
                <th className="py-2 pr-3">Classification</th>
                <th className="py-2 pr-3">Evidence</th>
                <th className="py-2">Provider</th>
              </tr>
            </thead>
            <tbody>
              {assessments.map((item) => (
                <AssessmentRow key={item.id} item={item} />
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <Section title="Evidence classification">
        {(evidenceQuery.data?.items.length ?? 0) === 0 ? (
          <EmptyRow>No evidence records were stored for this scan.</EmptyRow>
        ) : (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {evidenceQuery.data?.items.map((item) => (
              <li key={item.id} className="flex items-start justify-between gap-3 py-3">
                <div className="min-w-0">
                  <div className="break-words text-sm font-medium">{item.title}</div>
                  <div className="text-xs text-slate-500">{item.evidence_category}</div>
                </div>
                <EvidenceTypeBadge type={item.evidence_type} />
              </li>
            ))}
          </ul>
        )}
      </Section>
    </div>
  );
}

function AssessmentRow({ item }: { item: TrackerAssessment }) {
  const evidenceType = (item.evidence_type || "UNKNOWN") as EvidenceType;
  return (
    <tr className="border-t border-slate-100 dark:border-slate-800">
      <td className="break-all py-2 pr-3">{item.normalized_hostname || "Unavailable"}</td>
      <td className="py-2 pr-3">{classificationLabel(item.classification_status)}</td>
      <td className="py-2 pr-3">
        <EvidenceTypeBadge type={evidenceType} />
      </td>
      <td className="py-2">{item.matched_provider || "Not matched"}</td>
    </tr>
  );
}
