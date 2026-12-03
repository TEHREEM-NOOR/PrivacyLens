import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { AlertCircle, Database, Globe, Layers, Smartphone } from "lucide-react";
import { EvidenceTypeBadge } from "../components/EvidenceTypeBadge";
import { privacylensApi } from "../services/privacylensApi";

const EVIDENCE_COLORS: Record<string, string> = {
  OBSERVED: "#10b981",
  DECLARED: "#0ea5e9",
  INFERRED: "#f59e0b",
  UNKNOWN: "#64748b",
};

export function OverviewPage() {
  const overviewQuery = useQuery({
    queryKey: ["dashboard", "overview"],
    queryFn: privacylensApi.getDashboardOverview,
  });

  const systemInfoQuery = useQuery({
    queryKey: ["system", "info"],
    queryFn: privacylensApi.getSystemInfo,
  });

  if (overviewQuery.isLoading) {
    return (
      <div className="space-y-4">
        <h1 className="text-2xl font-bold tracking-tight">Overview</h1>
        <div className="rounded-xl border border-slate-200 bg-white p-8 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900">
          Loading workspace metrics from database...
        </div>
      </div>
    );
  }

  if (overviewQuery.isError || !overviewQuery.data) {
    return (
      <div className="space-y-4">
        <h1 className="text-2xl font-bold tracking-tight">Overview</h1>
        <div
          role="alert"
          className="flex items-center gap-3 rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/60 dark:text-rose-300"
        >
          <AlertCircle className="h-5 w-5 shrink-0" />
          <span>
            Unable to load overview metrics. Verify the backend API and PostgreSQL are running.
          </span>
        </div>
      </div>
    );
  }

  const data = overviewQuery.data;
  const chartData = [
    { name: "OBSERVED", count: data.evidence_by_type.OBSERVED },
    { name: "DECLARED", count: data.evidence_by_type.DECLARED },
    { name: "INFERRED", count: data.evidence_by_type.INFERRED },
    { name: "UNKNOWN", count: data.evidence_by_type.UNKNOWN },
  ];

  const primaryCards = [
    { label: "Analyzed Websites", value: data.total_websites, icon: Globe },
    { label: "Mobile Applications", value: data.total_mobile_apps, icon: Smartphone },
    { label: "Total Evidence Records", value: data.total_evidence_records, icon: Database },
    { label: "Recorded Scans", value: data.total_scans, icon: Layers },
  ];

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Privacy Intelligence Overview</h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Live metrics scoped to your account. Epistemic evidence categories are never merged.
          </p>
        </div>
        <Link
          to="/evidence"
          className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700"
        >
          Open Evidence Explorer
        </Link>
      </div>

      {/* Primary KPI Grid */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {primaryCards.map(({ label, value, icon: Icon }) => (
          <div
            key={label}
            className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
          >
            <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
              <span>{label}</span>
              <Icon className="h-4 w-4 text-slate-400" />
            </div>
            <div className="mt-2 text-3xl font-bold tracking-tight">{value}</div>
            {label === "Mobile Applications" && (
              <Link
                to="/mobile-analyzer"
                className="mt-2 inline-block text-xs font-medium text-indigo-600 hover:underline dark:text-indigo-400"
              >
                Open Android analyzer
              </Link>
            )}
          </div>
        ))}
      </div>

      {/* Epistemic Breakdown KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {(["OBSERVED", "DECLARED", "INFERRED", "UNKNOWN"] as const).map((type) => (
          <div
            key={type}
            className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900"
          >
            <div className="flex items-center justify-between">
              <EvidenceTypeBadge type={type} />
              <span className="text-xl font-semibold">{data.evidence_by_type[type]}</span>
            </div>
          </div>
        ))}
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Chart Card */}
        <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Evidence Distribution by Type
          </h2>
          {data.total_evidence_records === 0 ? (
            <div className="mt-6 flex h-56 flex-col items-center justify-center rounded-lg border border-dashed border-slate-200 p-6 text-center dark:border-slate-800">
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
                No evidence records stored yet
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Run a website scan or add an evidence record to view real distributions.
              </p>
            </div>
          ) : (
            <div className="mt-4 h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.2} />
                  <XAxis dataKey="name" tick={{ fontSize: 12 }} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12 }} />
                  <Tooltip />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                    {chartData.map((entry) => (
                      <Cell key={entry.name} fill={EVIDENCE_COLORS[entry.name]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </section>

        {/* Recent Activity */}
        <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Recent Evidence Activity
            </h2>
            <Link
              to="/evidence"
              className="text-xs font-medium text-indigo-600 hover:underline dark:text-indigo-400"
            >
              View all
            </Link>
          </div>
          {data.recent_evidence.length === 0 ? (
            <div className="mt-6 flex h-56 flex-col items-center justify-center rounded-lg border border-dashed border-slate-200 p-6 text-center dark:border-slate-800">
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
                No recent activity
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Run a website scan or add an evidence record to populate this list.
              </p>
            </div>
          ) : (
            <ul className="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
              {data.recent_evidence.map((item) => (
                <li key={item.id} className="flex items-start justify-between gap-3 py-3">
                  <div className="min-w-0">
                    <div className="truncate text-sm font-medium">{item.title}</div>
                    <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      {item.platform} · {item.evidence_category} · {item.detection_method}
                    </div>
                  </div>
                  <EvidenceTypeBadge type={item.evidence_type} />
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Recent scans
          </h2>
          <Link to="/scans" className="text-xs font-medium text-indigo-600 hover:underline dark:text-indigo-400">
            View history
          </Link>
        </div>
        {data.recent_scans.length === 0 ? (
          <div className="mt-4 rounded-lg border border-dashed border-slate-200 p-6 text-center dark:border-slate-800">
            <p className="text-sm font-medium">No scans recorded yet</p>
            <Link to="/website-scanner" className="mt-2 inline-block text-xs font-medium text-indigo-600">
              Start a website scan
            </Link>
          </div>
        ) : (
          <ul className="mt-4 divide-y divide-slate-100 text-sm dark:divide-slate-800">
            {data.recent_scans.map((scan) => (
              <li key={scan.id} className="flex items-center justify-between gap-3 py-3">
                <div className="min-w-0">
                  <div className="truncate font-medium">{scan.website_domain || scan.target_type}</div>
                  <div className="text-xs text-slate-500">
                    {scan.status} · {new Date(scan.created_at).toLocaleString()}
                  </div>
                </div>
                <Link to={`/scans/${scan.id}`} className="text-xs font-medium text-indigo-600 hover:underline">
                  View results
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Platform Module Readiness */}
      {systemInfoQuery.data && (
        <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Platform Module Readiness
          </h2>
          <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            {systemInfoQuery.data.modules.map((mod) => (
              <div
                key={mod.module}
                className="rounded-lg border border-slate-200 p-3 dark:border-slate-800"
              >
                <div className="text-xs font-medium text-slate-700 dark:text-slate-200">
                  {mod.module.replace(/_/g, " ")}
                </div>
                <div className="mt-1 flex items-center justify-between text-[11px]">
                  <span
                    className={
                      mod.status === "IMPLEMENTED"
                        ? "font-semibold text-emerald-600 dark:text-emerald-400"
                        : "text-slate-500 dark:text-slate-400"
                    }
                  >
                    {mod.status}
                  </span>
                  <span className="text-slate-400">{mod.milestone}</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
