import type { MonitoringCapability } from "@/api/types";

interface MonitoringStatusBadgeProps {
  status: string;
  isEnabled: boolean;
  capability?: MonitoringCapability | null;
}

const STATUS_STYLES: Record<string, { label: string; classes: string }> = {
  active: {
    label: "Active",
    classes: "border-emerald-500/30 bg-emerald-500/15 text-emerald-300",
  },
  pending: {
    label: "Pending",
    classes: "border-sky-500/30 bg-sky-500/15 text-sky-300",
  },
  paused: {
    label: "Paused",
    classes: "border-slate-600/50 bg-slate-700/40 text-slate-300",
  },
  needs_attention: {
    label: "Needs attention",
    classes: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  },
  error: {
    label: "Error",
    classes: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  },
  not_configured: {
    label: "Not configured",
    classes: "border-slate-600/50 bg-slate-800 text-slate-300",
  },
};

export function resolveMonitoringVisualState(
  status: string,
  isEnabled: boolean,
  capability?: MonitoringCapability | null
): string {
  if (!isEnabled || status === "paused") {
    return "paused";
  }
  if (capability && !capability.hibp_configured) {
    return "not_configured";
  }
  if (status in STATUS_STYLES) {
    return status;
  }
  return "pending";
}

export function formatMonitoringErrorCode(code: string | null): string | null {
  if (!code) return null;
  switch (code) {
    case "hibp_auth_error":
      return "Breach provider authentication needs attention.";
    case "hibp_rate_limited":
      return "Provider rate limit reached; check rescheduled automatically.";
    case "hibp_timeout":
    case "hibp_upstream_error":
    case "hibp_network_error":
      return "Temporary provider issue; check will retry automatically.";
    case "email_decryption_failed":
      return "Stored email could not be read; please remove and re-add this address.";
    default:
      return "Monitoring encountered an issue; check scheduled for retry.";
  }
}

export function MonitoringStatusBadge({
  status,
  isEnabled,
  capability,
}: MonitoringStatusBadgeProps) {
  const key = resolveMonitoringVisualState(status, isEnabled, capability);
  const style = STATUS_STYLES[key] ?? STATUS_STYLES.pending;
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${style.classes}`}
    >
      {style.label}
    </span>
  );
}
