import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertCircle, ChevronLeft, ChevronRight, Eye, Plus, X } from "lucide-react";
import { EvidenceTypeBadge } from "../components/EvidenceTypeBadge";
import { ApiError } from "../services/apiClient";
import { privacylensApi, type EvidenceFilters } from "../services/privacylensApi";
import type { EvidenceRecord, EvidenceType, Platform, TargetType } from "../types/api";

export function EvidenceExplorerPage() {
  const queryClient = useQueryClient();

  const [filters, setFilters] = useState<EvidenceFilters>({
    target_type: "",
    platform: "",
    evidence_type: "",
    evidence_category: "",
    page: 1,
    page_size: 10,
  });

  const [selectedRecord, setSelectedRecord] = useState<EvidenceRecord | null>(null);
  const [showCreateModal, setShowCreateModal] = useState(false);

  // Create form state
  const [targetType, setTargetType] = useState<TargetType>("WEBSITE");
  const [websiteUrl, setWebsiteUrl] = useState("");
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [platform, setPlatform] = useState<Platform>("WEB");
  const [evidenceType, setEvidenceType] = useState<EvidenceType>("OBSERVED");
  const [category, setCategory] = useState("cookie");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [normalizedValue, setNormalizedValue] = useState("");
  const [observedValue, setObservedValue] = useState("");
  const [source, setSource] = useState("manual_collector_entry");
  const [sourceReference, setSourceReference] = useState("");
  const [detectionMethod, setDetectionMethod] = useState("deterministic_inspection");
  const [confidence, setConfidence] = useState("1.0");
  const [formError, setFormError] = useState<string | null>(null);

  const evidenceQuery = useQuery({
    queryKey: ["evidence", filters],
    queryFn: () => privacylensApi.listEvidence(filters),
  });

  const websitesQuery = useQuery({
    queryKey: ["websites"],
    queryFn: () => privacylensApi.listWebsites(1, 50),
  });

  const appsQuery = useQuery({
    queryKey: ["mobile-apps"],
    queryFn: () => privacylensApi.listMobileApps(1, 50),
  });

  const createEvidenceMutation = useMutation({
    mutationFn: privacylensApi.createEvidence,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["evidence"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard", "overview"] });
      setShowCreateModal(false);
      setTitle("");
      setDescription("");
      setNormalizedValue("");
      setObservedValue("");
      setSourceReference("");
      setFormError(null);
    },
    onError: (err) => {
      setFormError(err instanceof ApiError ? err.message : "Failed to save evidence record.");
    },
  });

  const registerWebsiteAndUse = async () => {
    setFormError(null);
    if (!websiteUrl.trim()) {
      setFormError("Enter a website URL to register a target.");
      return;
    }
    try {
      const created = await privacylensApi.createWebsite({ url: websiteUrl.trim() });
      await queryClient.invalidateQueries({ queryKey: ["websites"] });
      setSelectedTargetId(created.id);
      setWebsiteUrl("");
    } catch (err) {
      setFormError(err instanceof ApiError ? err.message : "Unable to register website.");
    }
  };

  const handleCreateSubmit = (event: FormEvent) => {
    event.preventDefault();
    setFormError(null);

    const activeTargetId =
      selectedTargetId ||
      (targetType === "WEBSITE"
        ? websitesQuery.data?.items[0]?.id
        : appsQuery.data?.items[0]?.id);

    if (!activeTargetId) {
      setFormError("Register or select a target before creating an evidence record.");
      return;
    }

    const numericConfidence = Number(confidence);
    if (Number.isNaN(numericConfidence) || numericConfidence < 0 || numericConfidence > 1) {
      setFormError("Confidence must be between 0.0 and 1.0.");
      return;
    }

    createEvidenceMutation.mutate({
      target_type: targetType,
      target_id: activeTargetId,
      platform,
      evidence_category: category.trim(),
      evidence_type: evidenceType,
      title: title.trim(),
      description: description.trim(),
      observed_value: observedValue.trim() ? { raw: observedValue.trim() } : null,
      normalized_value: normalizedValue.trim(),
      source: source.trim(),
      source_reference: sourceReference.trim(),
      detection_method: detectionMethod.trim(),
      confidence: numericConfidence,
      observed_at: new Date().toISOString(),
      additional_metadata: {},
    });
  };

  const total = evidenceQuery.data?.total ?? 0;
  const page = filters.page ?? 1;
  const pageSize = filters.page_size ?? 10;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Evidence Explorer</h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Inspect normalized evidence records with provenance, detection method, and epistemic type.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowCreateModal(true)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700"
        >
          <Plus className="h-4 w-4" />
          Record Evidence
        </button>
      </div>

      {/* Filters */}
      <div className="grid gap-3 rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <label htmlFor="filter-type" className="mb-1 block text-xs font-medium text-slate-500">
            Evidence Type
          </label>
          <select
            id="filter-type"
            value={filters.evidence_type ?? ""}
            onChange={(e) =>
              setFilters((prev) => ({
                ...prev,
                evidence_type: e.target.value as EvidenceType | "",
                page: 1,
              }))
            }
            className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-950"
          >
            <option value="">All types</option>
            <option value="OBSERVED">OBSERVED</option>
            <option value="DECLARED">DECLARED</option>
            <option value="INFERRED">INFERRED</option>
            <option value="UNKNOWN">UNKNOWN</option>
          </select>
        </div>

        <div>
          <label htmlFor="filter-platform" className="mb-1 block text-xs font-medium text-slate-500">
            Platform
          </label>
          <select
            id="filter-platform"
            value={filters.platform ?? ""}
            onChange={(e) =>
              setFilters((prev) => ({
                ...prev,
                platform: e.target.value as Platform | "",
                page: 1,
              }))
            }
            className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-950"
          >
            <option value="">All platforms</option>
            <option value="WEB">WEB</option>
            <option value="BROWSER">BROWSER</option>
            <option value="ANDROID">ANDROID</option>
            <option value="IOS">IOS</option>
            <option value="UNKNOWN">UNKNOWN</option>
          </select>
        </div>

        <div>
          <label htmlFor="filter-target" className="mb-1 block text-xs font-medium text-slate-500">
            Target Type
          </label>
          <select
            id="filter-target"
            value={filters.target_type ?? ""}
            onChange={(e) =>
              setFilters((prev) => ({
                ...prev,
                target_type: e.target.value as TargetType | "",
                page: 1,
              }))
            }
            className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-950"
          >
            <option value="">All targets</option>
            <option value="WEBSITE">WEBSITE</option>
            <option value="MOBILE_APPLICATION">MOBILE_APPLICATION</option>
          </select>
        </div>

        <div>
          <label htmlFor="filter-category" className="mb-1 block text-xs font-medium text-slate-500">
            Category
          </label>
          <input
            id="filter-category"
            type="text"
            value={filters.evidence_category ?? ""}
            onChange={(e) =>
              setFilters((prev) => ({
                ...prev,
                evidence_category: e.target.value,
                page: 1,
              }))
            }
            placeholder="e.g. cookie, permission"
            className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-950"
          />
        </div>
      </div>

      {/* Table */}
      {evidenceQuery.isError ? (
        <div
          role="alert"
          className="flex items-center gap-2 rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/60 dark:text-rose-300"
        >
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>Failed to load evidence records.</span>
        </div>
      ) : evidenceQuery.isLoading ? (
        <div className="rounded-xl border border-slate-200 bg-white p-8 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900">
          Loading evidence records...
        </div>
      ) : (evidenceQuery.data?.items.length ?? 0) === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center dark:border-slate-700 dark:bg-slate-900">
          <p className="text-sm font-medium">No matching evidence records found</p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Adjust your filters or use "Record Evidence" to submit a standardized finding.
          </p>
        </div>
      ) : (
        <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
              <thead className="bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:bg-slate-800/60 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Title</th>
                  <th className="px-4 py-3">Platform</th>
                  <th className="px-4 py-3">Category</th>
                  <th className="px-4 py-3">Detection Method</th>
                  <th className="px-4 py-3">Confidence</th>
                  <th className="px-4 py-3">Observed At</th>
                  <th className="px-4 py-3 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {evidenceQuery.data?.items.map((record) => (
                  <tr
                    key={record.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <td className="whitespace-nowrap px-4 py-3">
                      <EvidenceTypeBadge type={record.evidence_type} />
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-medium">{record.title}</div>
                      <div className="max-w-xs truncate text-xs text-slate-500 dark:text-slate-400">
                        {record.description}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs">{record.platform}</td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs">
                      {record.evidence_category}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-600 dark:text-slate-300">
                      {record.detection_method}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs">
                      {record.confidence.toFixed(2)}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-500">
                      {new Date(record.observed_at).toLocaleString()}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => setSelectedRecord(record)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="flex items-center justify-between border-t border-slate-200 px-4 py-3 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-400">
            <span>
              Showing page {page} of {totalPages} ({total} total records)
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setFilters((prev) => ({ ...prev, page: Math.max(1, page - 1) }))}
                className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 disabled:opacity-40 dark:border-slate-700"
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Prev
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setFilters((prev) => ({ ...prev, page: page + 1 }))}
                className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1 disabled:opacity-40 dark:border-slate-700"
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Detail Modal */}
      {selectedRecord && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Evidence detail"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4"
        >
          <div className="max-h-[85vh] w-full max-w-2xl overflow-y-auto rounded-xl border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-start justify-between gap-4">
              <div>
                <EvidenceTypeBadge type={selectedRecord.evidence_type} />
                <h2 className="mt-2 text-lg font-bold">{selectedRecord.title}</h2>
              </div>
              <button
                type="button"
                onClick={() => setSelectedRecord(null)}
                className="rounded-md p-1 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                aria-label="Close detail dialog"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <p className="mt-3 text-sm text-slate-700 dark:text-slate-300">
              {selectedRecord.description}
            </p>

            <dl className="mt-5 grid gap-3 rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs dark:border-slate-800 dark:bg-slate-950 sm:grid-cols-2">
              <div>
                <dt className="text-slate-500">Target Type / ID</dt>
                <dd className="mt-0.5 font-mono">
                  {selectedRecord.target_type} · {selectedRecord.target_id}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Platform / Category</dt>
                <dd className="mt-0.5 font-mono">
                  {selectedRecord.platform} / {selectedRecord.evidence_category}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Normalized Value</dt>
                <dd className="mt-0.5 font-mono">{selectedRecord.normalized_value}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Source & Reference</dt>
                <dd className="mt-0.5 font-mono">
                  {selectedRecord.source} ({selectedRecord.source_reference})
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Detection Method</dt>
                <dd className="mt-0.5 font-mono">{selectedRecord.detection_method}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Confidence</dt>
                <dd className="mt-0.5 font-mono">{selectedRecord.confidence}</dd>
              </div>
            </dl>

            <div className="mt-4">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                Observed Value
              </div>
              <pre className="mt-1.5 overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-xs text-slate-100">
                {JSON.stringify(selectedRecord.observed_value, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* Create Evidence Modal */}
      {showCreateModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Create evidence record"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/60 p-4"
        >
          <div className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-xl border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <h2 className="text-lg font-bold">Record Standardized Evidence</h2>
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                className="rounded-md p-1 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                aria-label="Close modal"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            {formError && (
              <div
                role="alert"
                className="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700 dark:border-rose-900 dark:bg-rose-950/60 dark:text-rose-300"
              >
                {formError}
              </div>
            )}

            <form onSubmit={handleCreateSubmit} className="mt-4 space-y-3 text-sm">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium">Target Type</label>
                  <select
                    value={targetType}
                    onChange={(e) => {
                      setTargetType(e.target.value as TargetType);
                      setSelectedTargetId("");
                    }}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                  >
                    <option value="WEBSITE">WEBSITE</option>
                    <option value="MOBILE_APPLICATION">MOBILE_APPLICATION</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium">Target</label>
                  <select
                    value={selectedTargetId}
                    onChange={(e) => setSelectedTargetId(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                  >
                    <option value="">Select registered target</option>
                    {targetType === "WEBSITE"
                      ? websitesQuery.data?.items.map((w) => (
                          <option key={w.id} value={w.id}>
                            {w.domain} ({w.normalized_origin})
                          </option>
                        ))
                      : appsQuery.data?.items.map((a) => (
                          <option key={a.id} value={a.id}>
                            {a.package_name}
                          </option>
                        ))}
                  </select>
                </div>
              </div>

              {targetType === "WEBSITE" && (
                <div className="flex gap-2 rounded-lg border border-slate-200 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950">
                  <input
                    type="url"
                    value={websiteUrl}
                    onChange={(e) => setWebsiteUrl(e.target.value)}
                    placeholder="Quick register website: https://example.com"
                    className="flex-1 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs dark:border-slate-700 dark:bg-slate-900"
                  />
                  <button
                    type="button"
                    onClick={registerWebsiteAndUse}
                    className="rounded bg-slate-800 px-3 py-1 text-xs font-medium text-white hover:bg-slate-700 dark:bg-slate-700"
                  >
                    Add Website
                  </button>
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs font-medium">Evidence Type</label>
                  <select
                    value={evidenceType}
                    onChange={(e) => setEvidenceType(e.target.value as EvidenceType)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                  >
                    <option value="OBSERVED">OBSERVED</option>
                    <option value="DECLARED">DECLARED</option>
                    <option value="INFERRED">INFERRED</option>
                    <option value="UNKNOWN">UNKNOWN</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium">Platform</label>
                  <select
                    value={platform}
                    onChange={(e) => setPlatform(e.target.value as Platform)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                  >
                    <option value="WEB">WEB</option>
                    <option value="BROWSER">BROWSER</option>
                    <option value="ANDROID">ANDROID</option>
                    <option value="IOS">IOS</option>
                    <option value="UNKNOWN">UNKNOWN</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium">Confidence (0–1)</label>
                  <input
                    type="number"
                    step="0.05"
                    min="0"
                    max="1"
                    value={confidence}
                    onChange={(e) => setConfidence(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                  />
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium">Category</label>
                  <input
                    required
                    value={category}
                    onChange={(e) => setCategory(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium">Normalized Value</label>
                  <input
                    required
                    value={normalizedValue}
                    onChange={(e) => setNormalizedValue(e.target.value)}
                    placeholder="_ga / analytics.example.com"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium">Title</label>
                <input
                  required
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="First-party analytics cookie observed"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium">Description</label>
                <textarea
                  required
                  rows={2}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                />
              </div>

              <div className="grid gap-3 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs font-medium">Source</label>
                  <input
                    required
                    value={source}
                    onChange={(e) => setSource(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium">Source Reference</label>
                  <input
                    required
                    value={sourceReference}
                    onChange={(e) => setSourceReference(e.target.value)}
                    placeholder="https://example.com"
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium">Detection Method</label>
                  <input
                    required
                    value={detectionMethod}
                    onChange={(e) => setDetectionMethod(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium">Observed Value (Optional)</label>
                <input
                  value={observedValue}
                  onChange={(e) => setObservedValue(e.target.value)}
                  placeholder="Raw indicator metadata"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="rounded-lg border border-slate-300 px-4 py-2 text-xs font-medium dark:border-slate-700"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={createEvidenceMutation.isPending}
                  className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-700 disabled:opacity-60"
                >
                  {createEvidenceMutation.isPending ? "Saving..." : "Save Evidence"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
