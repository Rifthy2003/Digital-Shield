import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";

import {
  createMonitoringSubscription,
  deleteMonitoringSubscription,
  fetchMonitoringSubscriptions,
  pauseMonitoringSubscription,
  resumeMonitoringSubscription,
} from "@/api/endpoints";
import type { MonitoringCapability, MonitoringSubscription } from "@/api/types";
import { Card } from "@/components/Card";
import {
  formatMonitoringErrorCode,
  MonitoringStatusBadge,
} from "@/components/monitoring/MonitoringStatusBadge";

function extractFriendlyApiError(err: unknown, fallback: string): string {
  const status = (err as { response?: { status?: number } })?.response?.status;
  if (status === 401) return "Your session has expired. Please sign in again.";
  if (status === 404) return "This monitoring subscription could not be found.";
  if (status === 409) return "An active monitoring subscription already exists for this email address.";
  if (status === 429) return "Too many requests. Please wait a moment before trying again.";
  if (status === 400 || status === 422) {
    return "Please enter a valid email address and confirm monitoring consent.";
  }
  if (status && status >= 500) {
    return "Monitoring service is temporarily unavailable. Please try again shortly.";
  }
  return fallback;
}

function formatTimestamp(iso: string | null): string {
  if (!iso) return "Not yet";
  return new Date(iso).toLocaleString();
}

export function EmailMonitoringPanel() {
  const [subscriptions, setSubscriptions] = useState<MonitoringSubscription[]>([]);
  const [capability, setCapability] = useState<MonitoringCapability | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [email, setEmail] = useState("");
  const [consentGiven, setConsentGiven] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const submittingRef = useRef(false);

  const [feedback, setFeedback] = useState<{ type: "success" | "error"; message: string } | null>(
    null
  );
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<MonitoringSubscription | null>(null);

  const loadSubscriptions = useCallback(async () => {
    setLoadError(null);
    try {
      const data = await fetchMonitoringSubscriptions();
      setSubscriptions(data.subscriptions);
      setCapability(data.capability);
    } catch (err) {
      setLoadError(extractFriendlyApiError(err, "Could not load your monitored email addresses."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSubscriptions();
  }, [loadSubscriptions]);

  async function handleAddSubmit(e: FormEvent) {
    e.preventDefault();
    if (submittingRef.current || submitting) return;

    if (!consentGiven) {
      setFeedback({
        type: "error",
        message: "Please confirm your explicit consent before enabling continuous monitoring.",
      });
      return;
    }

    submittingRef.current = true;
    setSubmitting(true);
    setFeedback(null);
    try {
      const created = await createMonitoringSubscription({
        email: email.trim(),
        consent_given: true,
      });
      setSubscriptions((prev) => [created, ...prev]);
      setCapability(created.capability);
      setEmail("");
      setConsentGiven(false);
      setFeedback({
        type: "success",
        message: created.capability.hibp_configured
          ? `Monitoring added for ${created.masked_email}. Status is pending until the first check completes.`
          : `Monitoring saved for ${created.masked_email}, but automated checks are not operational until HIBP is configured.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        message: extractFriendlyApiError(err, "Could not add this email for monitoring."),
      });
    } finally {
      setSubmitting(false);
      submittingRef.current = false;
    }
  }

  async function handlePause(sub: MonitoringSubscription) {
    setBusyId(sub.id);
    setFeedback(null);
    try {
      const updated = await pauseMonitoringSubscription(sub.id);
      setSubscriptions((prev) => prev.map((item) => (item.id === sub.id ? updated : item)));
      setFeedback({
        type: "success",
        message: `Monitoring paused for ${updated.masked_email}. Breach history has been preserved.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        message: extractFriendlyApiError(err, "Could not pause monitoring."),
      });
    } finally {
      setBusyId(null);
    }
  }

  async function handleResume(sub: MonitoringSubscription) {
    setBusyId(sub.id);
    setFeedback(null);
    try {
      const updated = await resumeMonitoringSubscription(sub.id);
      setSubscriptions((prev) => prev.map((item) => (item.id === sub.id ? updated : item)));
      setCapability(updated.capability);
      setFeedback({
        type: "success",
        message: updated.capability.hibp_configured
          ? `Monitoring resumed for ${updated.masked_email}. Status is pending until the next check.`
          : `Monitoring resumed for ${updated.masked_email}, but automated checks remain inactive until HIBP is configured.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        message: extractFriendlyApiError(err, "Could not resume monitoring."),
      });
    } finally {
      setBusyId(null);
    }
  }

  async function handleConfirmDelete() {
    if (!confirmDelete) return;
    const target = confirmDelete;
    setBusyId(target.id);
    setFeedback(null);
    try {
      await deleteMonitoringSubscription(target.id);
      setSubscriptions((prev) => prev.filter((item) => item.id !== target.id));
      setConfirmDelete(null);
      setFeedback({
        type: "success",
        message: `Monitoring removed for ${target.masked_email}.`,
      });
    } catch (err) {
      setFeedback({
        type: "error",
        message: extractFriendlyApiError(err, "Could not delete this monitoring subscription."),
      });
    } finally {
      setBusyId(null);
    }
  }

  const totalCount = subscriptions.length;
  const activeCount = subscriptions.filter(
    (s) => s.is_enabled && s.status === "active" && (capability?.hibp_configured ?? true)
  ).length;
  const pausedCount = subscriptions.filter((s) => !s.is_enabled || s.status === "paused").length;
  const attentionCount = subscriptions.filter(
    (s) => s.status === "needs_attention" || s.status === "error"
  ).length;

  return (
    <Card className="space-y-5">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <h2 className="text-lg font-semibold">Continuous Email Breach Monitoring</h2>
          <p className="text-sm text-slate-400">
            Register email addresses you want Infora to monitor for newly discovered data breaches.
          </p>
        </div>
        {capability && (
          <span
            className={`inline-flex w-fit items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${
              capability.hibp_configured
                ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
                : "border-amber-500/40 bg-amber-500/15 text-amber-300"
            }`}
          >
            {capability.hibp_configured ? "Provider Configured" : "Provider Not Configured"}
          </span>
        )}
      </div>

      {capability && !capability.hibp_configured && (
        <div
          role="status"
          className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200"
        >
          {capability.message}
        </div>
      )}

      {/* Summary metrics */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-surface/60 p-3">
          <p className="text-xs text-slate-400">Monitored</p>
          <p className="mt-1 text-lg font-semibold text-slate-100">{totalCount}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-surface/60 p-3">
          <p className="text-xs text-slate-400">Active</p>
          <p className="mt-1 text-lg font-semibold text-emerald-300">{activeCount}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-surface/60 p-3">
          <p className="text-xs text-slate-400">Paused</p>
          <p className="mt-1 text-lg font-semibold text-slate-300">{pausedCount}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-surface/60 p-3">
          <p className="text-xs text-slate-400">Needs attention</p>
          <p className="mt-1 text-lg font-semibold text-amber-300">{attentionCount}</p>
        </div>
      </div>

      {/* Add Email Form */}
      <form onSubmit={handleAddSubmit} className="space-y-3 rounded-xl border border-slate-800/80 bg-surface/40 p-4">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
          <div className="flex-1 space-y-1">
            <label htmlFor="monitor-email-input" className="block text-xs font-medium text-slate-300">
              Email address to monitor
            </label>
            <input
              id="monitor-email-input"
              type="email"
              required
              placeholder="you@example.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-surface px-3 py-2 text-sm text-slate-100 focus:border-brand-500 focus:outline-none focus:ring-1 focus:ring-brand-500"
            />
          </div>
          <button
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-brand-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-brand-500 disabled:opacity-60"
          >
            {submitting ? "Adding…" : "Start monitoring"}
          </button>
        </div>

        <label htmlFor="monitor-consent-checkbox" className="flex items-start gap-2 text-xs text-slate-300">
          <input
            id="monitor-consent-checkbox"
            type="checkbox"
            checked={consentGiven}
            onChange={(e) => setConsentGiven(e.target.checked)}
            className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-surface text-brand-600 focus:ring-brand-500"
          />
          <span>
            I consent to Infora encrypting this email address and periodically checking it against
            known breach records.
          </span>
        </label>
      </form>

      {feedback && (
        <p
          role={feedback.type === "error" ? "alert" : "status"}
          className={`rounded-lg border p-3 text-xs ${
            feedback.type === "error"
              ? "border-rose-500/40 bg-rose-500/10 text-rose-200"
              : "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
          }`}
        >
          {feedback.message}
        </p>
      )}

      {loading ? (
        <p className="text-sm text-slate-400">Loading monitored email addresses…</p>
      ) : loadError ? (
        <div role="alert" className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-200">
          {loadError}
        </div>
      ) : subscriptions.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-800 p-5 text-center text-sm text-slate-400">
          No email addresses are being monitored yet. Add one above to receive alerts on newly discovered breaches.
        </div>
      ) : (
        <ul className="space-y-3">
          {subscriptions.map((sub) => {
            const isPaused = !sub.is_enabled || sub.status === "paused";
            const friendlyError = formatMonitoringErrorCode(sub.last_error_code);
            return (
              <li
                key={sub.id}
                className="flex flex-col justify-between gap-3 rounded-xl border border-slate-800 bg-surface/60 p-4 sm:flex-row sm:items-center"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-medium text-slate-100">
                      {sub.masked_email}
                    </span>
                    <MonitoringStatusBadge
                      status={sub.status}
                      isEnabled={sub.is_enabled}
                      capability={capability}
                    />
                    {sub.last_breach_count !== null && (
                      <span
                        className={`rounded-full px-2 py-0.5 text-xs font-medium ${
                          sub.last_breach_count > 0
                            ? "bg-rose-500/15 text-rose-300"
                            : "bg-emerald-500/15 text-emerald-300"
                        }`}
                      >
                        {sub.last_breach_count} breach(es)
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-400">
                    <span>Last checked: {formatTimestamp(sub.last_checked_at)}</span>
                    <span>Last successful: {formatTimestamp(sub.last_successful_check_at)}</span>
                    <span>Next check: {isPaused ? "Paused" : formatTimestamp(sub.next_check_at)}</span>
                  </div>

                  {friendlyError && (
                    <p className="text-xs text-amber-300">{friendlyError}</p>
                  )}
                </div>

                <div className="flex shrink-0 flex-wrap gap-2">
                  {isPaused ? (
                    <button
                      type="button"
                      disabled={busyId === sub.id}
                      onClick={() => handleResume(sub)}
                      className="rounded-lg border border-slate-700 bg-surface-raised px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-60"
                    >
                      Resume
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={busyId === sub.id}
                      onClick={() => handlePause(sub)}
                      className="rounded-lg border border-slate-700 bg-surface-raised px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-60"
                    >
                      Pause
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={busyId === sub.id}
                    onClick={() => setConfirmDelete(sub)}
                    className="rounded-lg border border-rose-500/40 px-3 py-1.5 text-xs font-medium text-rose-300 hover:bg-rose-500/10 disabled:opacity-60"
                  >
                    Delete
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {/* Confirmation dialog for deleting subscription */}
      {confirmDelete && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-delete-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
        >
          <div className="w-full max-w-md space-y-4 rounded-xl border border-slate-700 bg-surface-raised p-5 shadow-xl">
            <h3 id="confirm-delete-title" className="text-base font-semibold text-slate-100">
              Remove monitored email?
            </h3>
            <p className="text-sm text-slate-300">
              Stop continuous breach monitoring for{" "}
              <span className="font-mono font-medium">{confirmDelete.masked_email}</span>? This
              permanently removes the subscription and its breach baseline.
            </p>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmDelete(null)}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={busyId === confirmDelete.id}
                onClick={handleConfirmDelete}
                className="rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-60"
              >
                {busyId === confirmDelete.id ? "Removing…" : "Confirm delete"}
              </button>
            </div>
          </div>
        </div>
      )}
    </Card>
  );
}
