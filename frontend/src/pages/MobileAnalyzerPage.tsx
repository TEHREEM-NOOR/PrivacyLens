import { FormEvent, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { History } from "lucide-react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApkAnalysisView } from "../components/ApkAnalysisView";
import { ApiError } from "../services/apiClient";
import { privacylensApi } from "../services/privacylensApi";

export const MAX_APK_BYTES = 32 * 1024 * 1024;
const HISTORY_PAGE_SIZE = 10;

export function validateApkFile(file: File): string | null {
  if (file.size === 0) {
    return "Choose an APK file. Empty files are not accepted.";
  }
  if (file.size > MAX_APK_BYTES) {
    return "This file is larger than the 32 MiB limit.";
  }
  if (!file.name.toLowerCase().endsWith(".apk")) {
    return "Choose a file whose name ends in .apk. This check uses the filename only; the server still validates the contents.";
  }
  return null;
}

function uploadErrorMessage(error: unknown): string {
  if (!(error instanceof ApiError)) return "The APK analysis could not be started.";
  if (error.status === 401) return "Your session has ended. Sign in again.";
  if (error.status === 403) return "You do not have access to analyze this file.";
  if (error.status === 413) return "The file exceeds the 32 MiB upload limit.";
  if (error.status === 404) return "The analysis service could not be found.";
  if (error.status >= 500) return "The analysis service could not complete this request.";
  if (error.message.includes("Traceback")) return "The APK analysis could not be started.";
  return error.message;
}

function formatWhen(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Unavailable";
  return date.toLocaleString();
}

export function MobileAnalyzerPage() {
  const { analysisId } = useParams();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const fileInput = useRef<HTMLInputElement>(null);
  const submitting = useRef(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [page, setPage] = useState(1);

  const historyQuery = useQuery({
    queryKey: ["apk-analyses", page],
    queryFn: () => privacylensApi.listApkAnalyses(page, HISTORY_PAGE_SIZE),
  });

  const detailQuery = useQuery({
    queryKey: ["apk-analysis", analysisId],
    queryFn: () => privacylensApi.getApkAnalysis(analysisId ?? ""),
    enabled: Boolean(analysisId),
  });
  const permissionsQuery = useQuery({
    queryKey: ["apk-analysis", analysisId, "permissions"],
    queryFn: () => privacylensApi.listApkPermissions(analysisId ?? ""),
    enabled: Boolean(analysisId) && detailQuery.isSuccess,
  });
  const sdksQuery = useQuery({
    queryKey: ["apk-analysis", analysisId, "sdks"],
    queryFn: () => privacylensApi.listApkSdks(analysisId ?? ""),
    enabled: Boolean(analysisId) && detailQuery.isSuccess,
  });
  const evidenceQuery = useQuery({
    queryKey: ["apk-analysis", analysisId, "evidence"],
    queryFn: () => privacylensApi.listApkEvidence(analysisId ?? ""),
    enabled: Boolean(analysisId) && detailQuery.isSuccess,
  });

  const uploadMutation = useMutation({
    mutationFn: (file: File) => privacylensApi.createApkAnalysis(file),
    onSuccess: async (created) => {
      await queryClient.invalidateQueries({ queryKey: ["apk-analyses"] });
      setPage(1);
      setSelectedFile(null);
      if (fileInput.current) fileInput.current.value = "";
      navigate(`/mobile-analyzer/${created.id}`);
    },
  });

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (submitting.current || uploadMutation.isPending) return;
    if (!selectedFile) {
      setFormError("Choose an APK file.");
      return;
    }
    const validationError = validateApkFile(selectedFile);
    if (validationError) {
      setFormError(validationError);
      return;
    }
    setFormError(null);
    submitting.current = true;
    try {
      await uploadMutation.mutateAsync(selectedFile);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      setFormError(uploadErrorMessage(error));
    } finally {
      submitting.current = false;
    }
  };

  const total = historyQuery.data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / HISTORY_PAGE_SIZE));
  const detailMissing = detailQuery.error instanceof ApiError && detailQuery.error.status === 404;

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Android APK Analyzer</h1>
        <p className="mt-1 max-w-3xl text-sm text-slate-600 dark:text-slate-400">
          Upload an APK for static analysis. The file is not installed or executed, and it is not kept after
          analysis. A completed analysis does not mean the application is safe.
        </p>
      </div>

      <form
        onSubmit={onSubmit}
        className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900"
        aria-busy={uploadMutation.isPending}
      >
        <div>
          <label htmlFor="apk-file" className="text-sm font-medium">
            APK file
          </label>
          <input
            ref={fileInput}
            id="apk-file"
            name="file"
            type="file"
            accept=".apk,application/vnd.android.package-archive"
            disabled={uploadMutation.isPending}
            onChange={(event) => {
              setSelectedFile(event.target.files?.[0] ?? null);
              setFormError(null);
            }}
            className="mt-1 block w-full text-sm text-slate-600 file:mr-3 file:rounded-lg file:border-0 file:bg-indigo-50 file:px-3 file:py-2 file:text-sm file:font-medium file:text-indigo-700 dark:text-slate-300 dark:file:bg-indigo-950 dark:file:text-indigo-200"
          />
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            The filename and MIME type are convenience checks. The server accepts at most 32 MiB and validates the
            archive itself.
          </p>
          {selectedFile && (
            <p className="mt-2 text-sm">
              Selected file: <span className="font-medium">{selectedFile.name}</span> ({selectedFile.size} bytes)
            </p>
          )}
        </div>
        {formError && (
          <div
            role="alert"
            className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/60 dark:text-rose-300"
          >
            {formError}
          </div>
        )}
        <button
          type="submit"
          disabled={uploadMutation.isPending}
          className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-70"
        >
          {uploadMutation.isPending ? "Analyzing APK..." : "Upload and analyze"}
        </button>
        {uploadMutation.isPending && (
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Static analysis is running. This page waits until the server finishes.
          </p>
        )}
      </form>

      {analysisId && detailQuery.isLoading && (
        <p className="text-sm text-slate-500">Loading analysis...</p>
      )}
      {analysisId && detailQuery.isError && (
        <div
          role="alert"
          className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/60 dark:text-rose-300"
        >
          {detailMissing ? "This analysis could not be found." : "This analysis could not be loaded."}
        </div>
      )}
      {detailQuery.data && (
        <ApkAnalysisView
          detail={detailQuery.data}
          permissions={permissionsQuery.data?.items}
          sdks={sdksQuery.data?.items}
          evidence={evidenceQuery.data?.items}
          permissionsError={permissionsQuery.isError}
          sdksError={sdksQuery.isError}
          evidenceError={evidenceQuery.isError}
        />
      )}

      <section aria-label="APK analysis history" className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Analysis history
          </h2>
          <Link to="/mobile-analyzer" className="text-xs font-medium text-indigo-600 hover:underline dark:text-indigo-400">
            Upload another APK
          </Link>
        </div>
        {historyQuery.isLoading ? (
          <div className="rounded-xl border border-slate-200 bg-white p-8 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900">
            Loading APK history...
          </div>
        ) : historyQuery.isError ? (
          <div
            role="alert"
            className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/60 dark:text-rose-300"
          >
            APK history could not be loaded.
          </div>
        ) : total === 0 ? (
          <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-300 bg-white p-12 text-center dark:border-slate-700 dark:bg-slate-900">
            <History className="h-8 w-8 text-slate-400" />
            <h3 className="mt-3 text-sm font-semibold">No APK analyses yet</h3>
            <p className="mt-1 max-w-md text-xs text-slate-500 dark:text-slate-400">
              Upload an APK to store a static analysis for this account.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
              <thead className="bg-slate-50 text-xs uppercase text-slate-500 dark:bg-slate-800/60">
                <tr>
                  <th className="px-4 py-3">Application</th>
                  <th className="px-4 py-3">Version</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Counts</th>
                  <th className="px-4 py-3">Date</th>
                  <th className="px-4 py-3">Open</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {historyQuery.data?.items.map((item) => (
                  <tr key={item.id}>
                    <td className="px-4 py-3">
                      <div className="font-medium">{item.application_name || "Unavailable"}</div>
                      <div className="break-all text-xs text-slate-500">{item.package_name || "Unavailable"}</div>
                    </td>
                    <td className="px-4 py-3 text-xs">
                      {item.version_name || "Unavailable"}
                      {item.version_code ? ` (${item.version_code})` : ""}
                    </td>
                    <td className="px-4 py-3 text-xs font-semibold">{item.status}</td>
                    <td className="px-4 py-3 text-xs text-slate-500">
                      {item.permission_count} permissions · {item.sdk_match_count} SDK matches · {item.coverage}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-500">{formatWhen(item.created_at)}</td>
                    <td className="px-4 py-3 text-xs">
                      <Link
                        to={`/mobile-analyzer/${item.id}`}
                        className="font-medium text-indigo-600 hover:underline dark:text-indigo-400"
                      >
                        Open analysis
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="flex items-center justify-between border-t border-slate-200 px-4 py-3 text-xs dark:border-slate-800">
              <span>
                Page {page} of {pageCount}
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setPage((current) => Math.max(1, current - 1))}
                  disabled={page <= 1}
                  className="rounded border border-slate-200 px-2 py-1 disabled:opacity-50 dark:border-slate-700"
                >
                  Previous page
                </button>
                <button
                  type="button"
                  onClick={() => setPage((current) => current + 1)}
                  disabled={page >= pageCount}
                  className="rounded border border-slate-200 px-2 py-1 disabled:opacity-50 dark:border-slate-700"
                >
                  Next page
                </button>
              </div>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
