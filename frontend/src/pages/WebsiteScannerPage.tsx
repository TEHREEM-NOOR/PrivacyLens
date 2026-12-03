import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError } from "../services/apiClient";
import { privacylensApi } from "../services/privacylensApi";

function validateWebsiteUrl(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) {
    return "Enter a website URL.";
  }
  try {
    const parsed = new URL(trimmed);
    if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !parsed.hostname) {
      return "Enter a valid http or https URL.";
    }
  } catch {
    return "Enter a valid http or https URL.";
  }
  return null;
}

export function WebsiteScannerPage() {
  const navigate = useNavigate();
  const [url, setUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const validationError = validateWebsiteUrl(url);
    if (validationError) {
      setError(validationError);
      return;
    }
    setError(null);
    setIsSubmitting(true);
    try {
      const scan = await privacylensApi.startWebsiteScan(url.trim());
      navigate(`/scans/${scan.id}`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        return;
      }
      const message = err instanceof ApiError ? err.message : "The website scan could not be started.";
      setError(message);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Website Scanner</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Scan a public website for cookie, storage, network, and resource metadata. Tracker labels
          come only from the cited dataset.
        </p>
      </div>

      <form
        onSubmit={onSubmit}
        className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900"
      >
        <div>
          <label htmlFor="website-url" className="text-sm font-medium">
            Website URL
          </label>
          <input
            id="website-url"
            name="url"
            type="url"
            value={url}
            onChange={(event) => setUrl(event.target.value)}
            placeholder="https://example.com"
            className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm outline-none focus:border-indigo-500 dark:border-slate-700 dark:bg-slate-950"
            autoComplete="off"
          />
        </div>
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/60 dark:text-rose-300"
          >
            {error}
          </div>
        )}
        <button
          type="submit"
          disabled={isSubmitting}
          className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-70"
        >
          {isSubmitting ? "Scanning website..." : "Start scan"}
        </button>
        {isSubmitting && (
          <p className="text-sm text-slate-500 dark:text-slate-400">
            The scan is running. This page waits until the browser session finishes.
          </p>
        )}
      </form>
    </div>
  );
}
