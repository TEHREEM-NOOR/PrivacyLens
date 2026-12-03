import { Clock, Info } from "lucide-react";

interface PlannedModulePageProps {
  title: string;
  milestone: string;
  description: string;
  plannedCapabilities: string[];
  honestLimitations: string;
}

export function PlannedModulePage({
  title,
  milestone,
  description,
  plannedCapabilities,
  honestLimitations,
}: PlannedModulePageProps) {
  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">{title}</h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{description}</p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-200 bg-amber-50 px-3 py-1 text-xs font-semibold text-amber-800 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-300">
          <Clock className="h-3.5 w-3.5" />
          Planned ({milestone}) — Not Yet Implemented in M1
        </span>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
          Scheduled Capabilities
        </h2>
        <ul className="mt-4 space-y-2.5 text-sm text-slate-700 dark:text-slate-300">
          {plannedCapabilities.map((item) => (
            <li key={item} className="flex items-start gap-2.5">
              <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-indigo-500" />
              <span>{item}</span>
            </li>
          ))}
        </ul>
      </div>

      <div className="flex items-start gap-3 rounded-xl border border-slate-200 bg-slate-100/70 p-4 text-sm text-slate-700 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-300">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
        <div>
          <span className="font-medium">Scope & Limitations: </span>
          {honestLimitations}
        </div>
      </div>
    </div>
  );
}
