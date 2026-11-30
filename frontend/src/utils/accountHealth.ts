export interface HealthBadgeInfo {
  label: string;
  description: string;
  badgeClasses: string;
  recommendation: string | null;
}

export function getAccountHealthInfo(healthStatus?: string | null): HealthBadgeInfo {
  switch (healthStatus) {
    case "healthy":
      return {
        label: "Healthy",
        description: "Your account authorization is active and verified.",
        badgeClasses: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
        recommendation: null,
      };
    case "warning":
      return {
        label: "Warning",
        description: "A temporary provider issue occurred during the last verification check.",
        badgeClasses: "bg-amber-500/15 text-amber-700 dark:text-amber-300",
        recommendation: "Temporary provider issue — Infora will retry automatically, or you can retry shortly.",
      };
    case "needs_reauth":
      return {
        label: "Needs Reconnection",
        description: "Your provider authorization has expired or was revoked.",
        badgeClasses: "bg-rose-500/15 text-rose-700 dark:text-rose-300",
        recommendation: "Reconnect this account now to restore verification.",
      };
    case "disconnected":
      return {
        label: "Disconnected",
        description: "This account is currently disconnected.",
        badgeClasses: "bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-300",
        recommendation: "Reconnect this account if you want to link it again.",
      };
    default:
      return {
        label: "Unknown",
        description: "Waiting for the first scheduled verification check.",
        badgeClasses: "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
        recommendation: "Use Refresh health to run an immediate check.",
      };
  }
}

export function formatAccountHealthError(errorCode?: string | null): string | null {
  if (!errorCode) return null;
  switch (errorCode) {
    case "refresh_token_revoked":
      return "Your provider authorization was revoked or expired.";
    case "missing_refresh_token":
    case "missing_oauth_tokens":
      return "Stored authorization credentials are missing or incomplete.";
    case "provider_rate_limited":
      return "The provider temporarily rate-limited verification requests. Please try again shortly.";
    case "provider_refresh_failed":
    case "provider_not_configured":
      return "The provider could not be reached right now. Please try again later.";
    case "token_decryption_failed":
      return "Stored credentials could not be read; reconnecting will issue fresh credentials.";
    default:
      return "Verification encountered an issue; retrying automatically.";
  }
}

export function formatHealthTimestamp(iso?: string | null, fallback = "Not yet"): string {
  if (!iso) return fallback;
  return new Date(iso).toLocaleString();
}
