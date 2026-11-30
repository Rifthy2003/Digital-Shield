import { Link } from "react-router-dom";

import type { MonitoringCapability, MonitoringSubscription } from "@/api/types";
import { Card } from "@/components/Card";

interface MonitoringSummaryCardProps {
  subscriptions: MonitoringSubscription[];
  capability: MonitoringCapability | null;
  loading: boolean;
  error: boolean;
}

function latestTimestamp(values: Array<string | null>): string | null {
  const valid = values.filter((v): v is string => Boolean(v));
  if (valid.length === 0) return null;
  return valid.sort().at(-1) ?? null;
}

function earliestFutureTimestamp(values: Array<string | null>): string | null {
  const valid = values.filter((v): v is string => Boolean(v));
  if (valid.length === 0) return null;
  return valid.sort()[0] ?? null;
}

export function MonitoringSummaryCard({
  subscriptions,
  capability,
  loading,
  error,
}: MonitoringSummaryCardProps) {
  const total = subscriptions.length;
  const active = subscriptions.filter(
    (s) => s.is_enabled && s.status === "active" && (capability?.hibp_configured ?? true)
  ).length;
  const paused = subscriptions.filter((s) => !s.is_enabled || s.status === "paused").length;
  const needsAttention = subscriptions.filter(
    (s) => s.status === "needs_attention" || s.status === "error"
  ).length;
  const exposedCount = subscriptions.reduce((sum, s) => sum + (s.last_breach_count ?? 0), 0);
  const lastSuccess = latestTimestamp(subscriptions.map((s) => s.last_successful_check_at));
  const nextCheck = earliestFutureTimestamp(
    subscriptions.filter((s) => s.is_enabled && s.status !== "paused").map((s) => s.next_check_at)
  );

  return (
    <Card className="space-y-4 border-slate-800/80 bg-surface-raised/90">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
            Email Breach Monitoring
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Continuous monitoring status and exposure summary
          </p>
        </div>
        <Link to="/breach-checker" className="text-xs font-medium text-brand-500 hover:underline">
          Manage monitoring →
        </Link>
      </div>

      {loading ? (
        <p className="text-xs text-slate-400">Loading monitoring status…</p>
      ) : error ? (
        <p className="text-xs text-slate-400">Monitoring summary unavailable right now.</p>
      ) : (
        <>
          {capability && !capability.hibp_configured && (
            <p className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-xs text-amber-200">
              HIBP provider is not configured on this server; automated checks are paused.
            </p>
          )}

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <div>
              <p className="text-[11px] text-slate-400">Monitored emails</p>
              <p className="text-base font-semibold text-slate-100">{total}</p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">Active</p>
              <p className="text-base font-semibold text-emerald-300">{active}</p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">Paused</p>
              <p className="text-base font-semibold text-slate-300">{paused}</p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">Needs attention</p>
              <p className="text-base font-semibold text-amber-300">{needsAttention}</p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">Known breaches</p>
              <p
                className={`text-base font-semibold ${
                  exposedCount > 0 ? "text-rose-300" : "text-emerald-300"
                }`}
              >
                {exposedCount}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap gap-x-6 gap-y-1 border-t border-slate-800/80 pt-3 text-xs text-slate-400">
            <span>
              Last successful check:{" "}
              {lastSuccess ? new Date(lastSuccess).toLocaleString() : "Not yet"}
            </span>
            <span>
              Next scheduled check:{" "}
              {nextCheck ? new Date(nextCheck).toLocaleString() : "None scheduled"}
            </span>
          </div>
        </>
      )}
    </Card>
  );
}
