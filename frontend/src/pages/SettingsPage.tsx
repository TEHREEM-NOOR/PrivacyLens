import { FormEvent, useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { CheckCircle2, ShieldAlert } from "lucide-react";
import { useAuth } from "../features/auth/AuthContext";
import { useTheme } from "../hooks/ThemeContext";
import { ApiError } from "../services/apiClient";
import { privacylensApi } from "../services/privacylensApi";
import type { ConsentCategory } from "../types/api";

export function SettingsPage() {
  const { user, refreshUser, logout } = useAuth();
  const { theme, setTheme } = useTheme();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState(user?.full_name ?? "");
  const [retentionDays, setRetentionDays] = useState(String(user?.retention_days ?? 90));
  const [profileStatus, setProfileStatus] = useState<string | null>(null);
  const [profileError, setProfileError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  useEffect(() => {
    if (user) {
      setFullName(user.full_name);
      setRetentionDays(String(user.retention_days));
    }
  }, [user]);

  const consentsQuery = useQuery({
    queryKey: ["consents"],
    queryFn: privacylensApi.getConsents,
  });

  const historyQuery = useQuery({
    queryKey: ["consents", "history"],
    queryFn: privacylensApi.getConsentHistory,
  });

  const updateConsentMutation = useMutation({
    mutationFn: ({ category, granted }: { category: ConsentCategory; granted: boolean }) =>
      privacylensApi.updateConsent(category, { granted }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["consents"] });
    },
  });

  const handleProfileSave = async (event: FormEvent) => {
    event.preventDefault();
    setProfileStatus(null);
    setProfileError(null);
    try {
      await privacylensApi.updateProfile({
        full_name: fullName.trim(),
        retention_days: Number(retentionDays),
      });
      await refreshUser();
      setProfileStatus("Profile preferences saved.");
    } catch (err) {
      setProfileError(err instanceof ApiError ? err.message : "Failed to update profile.");
    }
  };

  const handleDeleteAccount = async () => {
    await privacylensApi.deleteAccount();
    await logout();
    navigate("/login", { replace: true });
  };

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Settings & Privacy Controls</h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Manage your profile, explicit data-processing consents, appearance, and account lifecycle.
        </p>
      </div>

      {/* User Profile */}
      <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold">Account Profile</h2>
        <form onSubmit={handleProfileSave} className="mt-4 grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="settings-name" className="mb-1 block text-xs font-medium">
              Full Name
            </label>
            <input
              id="settings-name"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
            />
          </div>
          <div>
            <label htmlFor="settings-retention" className="mb-1 block text-xs font-medium">
              Evidence Retention (Days)
            </label>
            <input
              id="settings-retention"
              type="number"
              min={7}
              max={3650}
              value={retentionDays}
              onChange={(e) => setRetentionDays(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-950"
            />
          </div>
          <div className="sm:col-span-2 flex items-center justify-between gap-3">
            <div className="text-xs text-slate-500">Signed in as {user?.email}</div>
            <button
              type="submit"
              className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-700"
            >
              Save Profile
            </button>
          </div>
        </form>
        {profileStatus && (
          <div className="mt-3 flex items-center gap-2 text-xs text-emerald-600 dark:text-emerald-400">
            <CheckCircle2 className="h-4 w-4" />
            <span>{profileStatus}</span>
          </div>
        )}
        {profileError && (
          <div role="alert" className="mt-3 text-xs text-rose-600 dark:text-rose-400">
            {profileError}
          </div>
        )}
      </section>

      {/* Explicit Consent Preferences */}
      <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold">Explicit Consent Preferences</h2>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          All optional data collection, browser sync, and external AI processing permissions are
          denied by default until you explicitly enable them.
        </p>

        <div className="mt-4 space-y-3">
          {consentsQuery.isLoading ? (
            <div className="text-sm text-slate-500">Loading consent settings...</div>
          ) : (
            consentsQuery.data?.map((consent) => (
              <div
                key={consent.category}
                className="flex items-start justify-between gap-4 rounded-lg border border-slate-200 p-4 dark:border-slate-800"
              >
                <div>
                  <div className="font-mono text-xs font-semibold">{consent.category}</div>
                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                    {consent.purpose}
                  </p>
                  <div className="mt-1 text-[11px] text-slate-400">
                    Policy v{consent.policy_version} ·{" "}
                    {consent.decided_at
                      ? `Updated ${new Date(consent.decided_at).toLocaleString()}`
                      : "Default (Denied)"}
                  </div>
                </div>
                <label className="inline-flex cursor-pointer items-center gap-2">
                  <input
                    type="checkbox"
                    aria-label={`Consent ${consent.category}`}
                    checked={consent.granted}
                    disabled={updateConsentMutation.isPending}
                    onChange={(e) =>
                      updateConsentMutation.mutate({
                        category: consent.category,
                        granted: e.target.checked,
                      })
                    }
                    className="h-4 w-4 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                  />
                  <span className="text-xs font-medium">
                    {consent.granted ? "Granted" : "Denied"}
                  </span>
                </label>
              </div>
            ))
          )}
        </div>

        {(historyQuery.data?.length ?? 0) > 0 && (
          <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-800">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              Recent Consent Audit Trail
            </h3>
            <ul className="mt-2 space-y-1.5 text-xs text-slate-600 dark:text-slate-400">
              {historyQuery.data?.slice(0, 5).map((entry) => (
                <li key={entry.id} className="flex justify-between">
                  <span>
                    <span className="font-mono">{entry.category}</span> →{" "}
                    <strong>{entry.granted ? "GRANTED" : "DENIED"}</strong>
                  </span>
                  <span>{new Date(entry.recorded_at).toLocaleString()}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {/* Theme */}
      <section className="rounded-xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold">Appearance</h2>
        <div className="mt-3 flex gap-3">
          {(["light", "dark"] as const).map((option) => (
            <button
              key={option}
              type="button"
              onClick={() => setTheme(option)}
              className={`rounded-lg border px-4 py-2 text-xs font-medium capitalize ${
                theme === option
                  ? "border-indigo-600 bg-indigo-50 text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300"
                  : "border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-300"
              }`}
            >
              {option} theme
            </button>
          ))}
        </div>
      </section>

      {/* Account Deletion */}
      <section className="rounded-xl border border-rose-200 bg-white p-6 dark:border-rose-900/60 dark:bg-slate-900">
        <div className="flex items-start gap-3">
          <ShieldAlert className="mt-0.5 h-5 w-5 text-rose-600" />
          <div className="flex-1">
            <h2 className="text-base font-semibold text-rose-700 dark:text-rose-400">
              Delete Account & Owned Data
            </h2>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
              Permanently deletes your PRIVACYLENS user account, consent history, targets, and
              evidence records. This action cannot be undone.
            </p>
            {!confirmDelete ? (
              <button
                type="button"
                onClick={() => setConfirmDelete(true)}
                className="mt-3 rounded-lg border border-rose-300 px-3.5 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50 dark:border-rose-800 dark:text-rose-300 dark:hover:bg-rose-950/60"
              >
                Request Account Deletion
              </button>
            ) : (
              <div className="mt-3 flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleDeleteAccount}
                  className="rounded-lg bg-rose-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-rose-700"
                >
                  Confirm Permanent Deletion
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmDelete(false)}
                  className="rounded-lg border border-slate-300 px-3.5 py-1.5 text-xs font-medium dark:border-slate-700"
                >
                  Cancel
                </button>
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
