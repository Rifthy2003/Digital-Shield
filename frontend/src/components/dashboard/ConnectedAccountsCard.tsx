import { Link } from "react-router-dom";
import type { ConnectedAccount, OAuthProviderInfo } from "@/api/types";
import { Card } from "@/components/Card";
import { formatHealthTimestamp, getAccountHealthInfo } from "@/utils/accountHealth";

interface ConnectedAccountsCardProps {
  providers: OAuthProviderInfo[];
  accounts: ConnectedAccount[];
  loading: boolean;
  error: boolean;
}

export function ConnectedAccountsCard({
  providers,
  accounts,
  loading,
  error,
}: ConnectedAccountsCardProps) {
  const googleProvider = providers.find((p) => p.provider === "google");
  const microsoftProvider = providers.find((p) => p.provider === "microsoft");
  const googleAccounts = accounts.filter((a) => a.provider === "google");
  const microsoftAccounts = accounts.filter((a) => a.provider === "microsoft");
  const connectedProviderCount = new Set(accounts.map((a) => a.provider)).size;
  const needsReauthCount = accounts.filter((a) => a.health_status === "needs_reauth").length;
  const warningCount = accounts.filter((a) => a.health_status === "warning").length;
  const accountSummary =
    microsoftAccounts.length === 0
      ? `${googleAccounts.length} Google account${googleAccounts.length === 1 ? "" : "s"}`
      : `${accounts.length} account${accounts.length === 1 ? "" : "s"}`;

  return (
    <Card className="space-y-4 border-slate-800/80 bg-surface-raised/90">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
            Connected Accounts
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            {loading
              ? "Loading provider status…"
              : error
                ? "Connected account status unavailable"
                : `${connectedProviderCount} connected provider${connectedProviderCount === 1 ? "" : "s"} · ${accountSummary}`}
          </p>
        </div>
        <Link
          to="/connected-accounts"
          className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-semibold text-slate-200 transition-colors hover:bg-slate-800"
        >
          Manage
        </Link>
      </div>

      {loading ? (
        <p className="py-4 text-xs text-slate-400">Loading connected accounts…</p>
      ) : error ? (
        <p className="py-2 text-xs text-risk-high">Could not load connected accounts.</p>
      ) : (
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-2">
            <div className="flex items-center justify-between rounded-xl border border-slate-800 bg-surface/60 px-3 py-2 text-xs">
              <span className="font-medium text-slate-200">Google</span>
              <span
                className={`rounded-full px-2 py-0.5 font-medium ${
                  googleProvider?.configured
                    ? "bg-risk-low/15 text-risk-low"
                    : "bg-slate-800 text-slate-400"
                }`}
              >
                {googleProvider?.configured ? "Configured" : "Not configured"}
              </span>
            </div>
            <div className="flex items-center justify-between rounded-xl border border-slate-800 bg-surface/60 px-3 py-2 text-xs">
              <span className="font-medium text-slate-200">Microsoft</span>
              <span
                className={`rounded-full px-2 py-0.5 font-medium ${
                  microsoftProvider?.configured
                    ? "bg-risk-low/15 text-risk-low"
                    : "bg-slate-800 text-slate-400"
                }`}
              >
                {microsoftProvider?.configured ? "Configured" : "Not configured"}
              </span>
            </div>
          </div>

          {needsReauthCount > 0 && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-200">
              {needsReauthCount} connected account{needsReauthCount === 1 ? "" : "s"} require
              reconnection.{" "}
              <Link to="/connected-accounts" className="font-semibold underline">
                Reconnect now →
              </Link>
            </div>
          )}

          {warningCount > 0 && needsReauthCount === 0 && (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-xs text-amber-200">
              {warningCount} connected account{warningCount === 1 ? "" : "s"} experienced a
              temporary provider check issue. Retry shortly or inspect in Connected Accounts.
            </div>
          )}

          {accounts.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-800 p-4 text-center text-xs text-slate-400">
              No external accounts connected yet.{" "}
              <Link to="/connected-accounts" className="font-medium text-brand-500 hover:underline">
                Connect an account →
              </Link>
            </div>
          ) : (
            <ul className="space-y-2">
              {accounts.map((acc) => {
                const info = getAccountHealthInfo(acc.health_status);
                const providerLabel = acc.provider === "microsoft" ? "Microsoft" : "Google";
                return (
                  <li
                    key={acc.id}
                    className="space-y-1.5 rounded-xl border border-slate-800 bg-surface/50 px-3.5 py-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <p className="truncate text-sm font-medium text-slate-100">
                          {acc.display_name ?? acc.provider_email ?? `${providerLabel} Account`}
                        </p>
                        {acc.provider_email && (
                          <p className="truncate text-xs text-slate-400">{acc.provider_email}</p>
                        )}
                        <p className="text-[11px] text-slate-500">
                          {providerLabel} · Connection: {acc.status}
                        </p>
                      </div>
                      <span
                        className={`shrink-0 rounded-full px-2.5 py-0.5 text-xs font-medium ${info.badgeClasses}`}
                      >
                        {info.label}
                      </span>
                    </div>

                    <div className="flex flex-wrap gap-x-4 gap-y-0.5 text-[11px] text-slate-400">
                      <span>
                        Last check: {formatHealthTimestamp(acc.last_health_check_at, "Pending")}
                      </span>
                      <span>
                        Last verified:{" "}
                        {formatHealthTimestamp(acc.last_successful_health_check_at, "Pending")}
                      </span>
                      <span>Refresh: {acc.last_refresh_status ?? "Not needed yet"}</span>
                      {acc.next_health_check_at && (
                        <span>
                          Next check: {formatHealthTimestamp(acc.next_health_check_at)}
                        </span>
                      )}
                    </div>

                    {acc.health_status === "needs_reauth" && (
                      <Link
                        to="/connected-accounts"
                        className="inline-block text-[11px] font-medium text-rose-300 hover:underline"
                      >
                        Reconnect {providerLabel} account →
                      </Link>
                    )}
                  </li>
                );
              })}
            </ul>
          )}

          <p className="text-[11px] text-slate-500">
            Verified: OAuth connection status and token refresh health. Unavailable: private
            sign-in history, active provider devices, and external MFA status.
          </p>
        </div>
      )}
    </Card>
  );
}
