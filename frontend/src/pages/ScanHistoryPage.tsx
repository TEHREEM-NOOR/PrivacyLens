import { useQuery } from "@tanstack/react-query";
import { History } from "lucide-react";
import { Link } from "react-router-dom";
import { privacylensApi } from "../services/privacylensApi";

export function ScanHistoryPage() {
  const scansQuery = useQuery({
    queryKey: ["scans"],
    queryFn: () => privacylensApi.listScans(1, 20),
  });

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Scan History</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Website scan executions stored for this account.
        </p>
      </div>

      {scansQuery.isLoading ? (
        <div className="rounded-xl border border-slate-200 bg-white p-8 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900">
          Loading scan history...
        </div>
      ) : scansQuery.isError ? (
        <div
          role="alert"
          className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/60 dark:text-rose-300"
        >
          Scan history could not be loaded.
        </div>
      ) : (scansQuery.data?.items.length ?? 0) === 0 ? (
        <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-300 bg-white p-12 text-center dark:border-slate-700 dark:bg-slate-900">
          <History className="h-8 w-8 text-slate-400" />
          <h2 className="mt-3 text-sm font-semibold">No scan runs recorded yet</h2>
          <p className="mt-1 max-w-md text-xs text-slate-500 dark:text-slate-400">
            Start a website scan to record cookie, storage, and network metadata for your account.
          </p>
          <Link
            to="/website-scanner"
            className="mt-4 rounded-lg bg-indigo-600 px-3 py-2 text-xs font-medium text-white hover:bg-indigo-700"
          >
            Open website scanner
          </Link>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <table className="min-w-full divide-y divide-slate-200 text-left text-sm dark:divide-slate-800">
            <thead className="bg-slate-50 text-xs uppercase text-slate-500 dark:bg-slate-800/60">
              <tr>
                <th className="px-4 py-3">Website</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Summary</th>
                <th className="px-4 py-3">Date</th>
                <th className="px-4 py-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {scansQuery.data?.items.map((scan) => (
                <tr key={scan.id}>
                  <td className="break-all px-4 py-3 font-medium">
                    {scan.website_domain || scan.target_type}
                  </td>
                  <td className="px-4 py-3 text-xs font-semibold">{scan.status}</td>
                  <td className="px-4 py-3 text-xs text-slate-500">
                    {String(scan.summary_metrics.persisted_cookies ?? scan.summary_metrics.cookie_count ?? 0)}{" "}
                    cookies ·{" "}
                    {String(scan.summary_metrics.known_tracker_count ?? 0)} known trackers
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-500">
                    {new Date(scan.started_at || scan.created_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-3 text-xs">
                    <Link to={`/scans/${scan.id}`} className="font-medium text-indigo-600 hover:underline">
                      View results
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
