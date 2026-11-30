import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import * as endpoints from "@/api/endpoints";
import type { Alert, MonitoringCapability, MonitoringSubscription } from "@/api/types";
import { MonitoringSummaryCard } from "@/components/dashboard/MonitoringSummaryCard";
import { ScoreBreakdownCard } from "@/components/dashboard/ScoreBreakdownCard";
import { EmailMonitoringPanel } from "@/components/monitoring/EmailMonitoringPanel";
import AlertsPage from "@/pages/Alerts";

vi.mock("@/api/endpoints", async () => {
  const actual = await vi.importActual<typeof import("@/api/endpoints")>("@/api/endpoints");
  return {
    ...actual,
    fetchMonitoringSubscriptions: vi.fn(),
    createMonitoringSubscription: vi.fn(),
    pauseMonitoringSubscription: vi.fn(),
    resumeMonitoringSubscription: vi.fn(),
    deleteMonitoringSubscription: vi.fn(),
    fetchAlerts: vi.fn(),
    markAlertRead: vi.fn(),
    resolveAlert: vi.fn(),
  };
});

const configuredCap: MonitoringCapability = {
  hibp_configured: true,
  monitoring_operational: true,
  message: "Continuous breach monitoring is configured.",
};

const unconfiguredCap: MonitoringCapability = {
  hibp_configured: false,
  monitoring_operational: false,
  message: "Continuous breach monitoring is not operational because HIBP_API_KEY is not configured.",
};

const sampleSub: MonitoringSubscription = {
  id: "sub-1",
  masked_email: "r***y@example.com",
  source: "manual",
  status: "active",
  is_enabled: true,
  consent_given: true,
  consent_at: "2026-11-29T10:00:00Z",
  last_checked_at: "2026-11-29T12:00:00Z",
  last_successful_check_at: "2026-11-29T12:00:00Z",
  next_check_at: "2026-11-30T12:00:00Z",
  last_breach_count: 2,
  last_error_code: null,
  created_at: "2026-11-29T10:00:00Z",
  updated_at: "2026-11-29T12:00:00Z",
  capability: configuredCap,
};

describe("Continuous Email Monitoring UI & Controls", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("shows loading state and then empty state when no subscriptions exist", async () => {
    let resolveFn!: (v: { capability: MonitoringCapability; subscriptions: MonitoringSubscription[] }) => void;
    vi.mocked(endpoints.fetchMonitoringSubscriptions).mockReturnValueOnce(
      new Promise((resolve) => {
        resolveFn = resolve;
      })
    );

    render(<EmailMonitoringPanel />);
    expect(screen.getByText(/Loading monitored email addresses/i)).toBeInTheDocument();

    resolveFn({ capability: configuredCap, subscriptions: [] });
    await waitFor(() => {
      expect(screen.getByText(/No email addresses are being monitored yet/i)).toBeInTheDocument();
    });
  });

  it("renders subscription list with masked email, status badge, and breach count", async () => {
    vi.mocked(endpoints.fetchMonitoringSubscriptions).mockResolvedValueOnce({
      capability: configuredCap,
      subscriptions: [sampleSub],
    });

    render(<EmailMonitoringPanel />);

    await waitFor(() => {
      expect(screen.getByText("r***y@example.com")).toBeInTheDocument();
    });
    expect(screen.getByText("2 breach(es)")).toBeInTheDocument();
    expect(screen.getByText("Provider Configured")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Pause" })).toBeInTheDocument();
  });

  it("shows Not configured state honestly when HIBP_API_KEY is missing", async () => {
    vi.mocked(endpoints.fetchMonitoringSubscriptions).mockResolvedValueOnce({
      capability: unconfiguredCap,
      subscriptions: [{ ...sampleSub, status: "pending", capability: unconfiguredCap }],
    });

    render(<EmailMonitoringPanel />);

    await waitFor(() => {
      expect(screen.getByText("Provider Not Configured")).toBeInTheDocument();
    });
    expect(screen.getByText("Not configured")).toBeInTheDocument();
    expect(screen.getByText(/HIBP_API_KEY is not configured/i)).toBeInTheDocument();
  });

  it("requires explicit consent before submitting add-email form and handles 409 duplicate", async () => {
    vi.mocked(endpoints.fetchMonitoringSubscriptions).mockResolvedValueOnce({
      capability: configuredCap,
      subscriptions: [],
    });

    render(<EmailMonitoringPanel />);
    await waitFor(() => {
      expect(screen.getByLabelText(/Email address to monitor/i)).toBeInTheDocument();
    });

    fireEvent.change(screen.getByLabelText(/Email address to monitor/i), {
      target: { value: "citizen@example.com" },
    });
    // Submit without consent checked
    fireEvent.click(screen.getByRole("button", { name: "Start monitoring" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/explicit consent/i);
    expect(endpoints.createMonitoringSubscription).not.toHaveBeenCalled();

    // Check consent and test 409 duplicate handling
    fireEvent.click(screen.getByLabelText(/I consent to Infora/i));
    vi.mocked(endpoints.createMonitoringSubscription).mockRejectedValueOnce({
      response: { status: 409 },
    });
    fireEvent.click(screen.getByRole("button", { name: "Start monitoring" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/already exists/i);

    // Succeed on valid submission
    vi.mocked(endpoints.createMonitoringSubscription).mockResolvedValueOnce({
      ...sampleSub,
      id: "sub-new",
      masked_email: "c***n@example.com",
      status: "pending",
      last_breach_count: null,
    });
    fireEvent.click(screen.getByRole("button", { name: "Start monitoring" }));
    await waitFor(() => {
      expect(screen.getByText("c***n@example.com")).toBeInTheDocument();
    });
  });

  it("supports pause, resume, and delete with confirmation dialog", async () => {
    vi.mocked(endpoints.fetchMonitoringSubscriptions).mockResolvedValueOnce({
      capability: configuredCap,
      subscriptions: [sampleSub],
    });
    vi.mocked(endpoints.pauseMonitoringSubscription).mockResolvedValueOnce({
      ...sampleSub,
      is_enabled: false,
      status: "paused",
      next_check_at: null,
    });
    vi.mocked(endpoints.resumeMonitoringSubscription).mockResolvedValueOnce({
      ...sampleSub,
      is_enabled: true,
      status: "pending",
    });
    vi.mocked(endpoints.deleteMonitoringSubscription).mockResolvedValueOnce(undefined);

    render(<EmailMonitoringPanel />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Pause" })).toBeInTheDocument();
    });

    // Pause
    fireEvent.click(screen.getByRole("button", { name: "Pause" }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Resume" })).toBeInTheDocument();
    });
    expect(screen.getByText("2 breach(es)")).toBeInTheDocument();

    // Resume
    fireEvent.click(screen.getByRole("button", { name: "Resume" }));
    await waitFor(() => {
      expect(screen.getByText("Pending")).toBeInTheDocument();
    });

    // Delete requires confirmation dialog
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(endpoints.deleteMonitoringSubscription).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm delete" }));
    await waitFor(() => {
      expect(screen.queryByText("r***y@example.com")).not.toBeInTheDocument();
    });
  });

  it("renders friendly API error state when subscription load fails", async () => {
    vi.mocked(endpoints.fetchMonitoringSubscriptions).mockRejectedValueOnce({
      response: { status: 500 },
    });

    render(<EmailMonitoringPanel />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/temporarily unavailable/i);
  });

  it("renders breach alert with safe action_url on AlertsPage and Security Score explanation", async () => {
    const breachAlert: Alert = {
      id: "al-mon-1",
      severity: "high",
      category: "breach_exposure",
      title: "New data breach detected",
      message: "A newly discovered data breach affects r***y@example.com.",
      action_url: "/breach-checker",
      is_read: false,
      is_resolved: false,
      created_at: "2026-11-29T12:05:00Z",
    };
    vi.mocked(endpoints.fetchAlerts).mockResolvedValueOnce([breachAlert]);

    render(
      <MemoryRouter>
        <AlertsPage />
        <ScoreBreakdownCard
          breakdown={{
            breach_exposure: {
              points: 0,
              max_points: 30,
              reason: "Verified breach exposure detected on a checked or monitored email.",
            },
          }}
        />
        <MonitoringSummaryCard
          subscriptions={[sampleSub]}
          capability={configuredCap}
          loading={false}
          error={false}
        />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("New data breach detected")).toBeInTheDocument();
    });
    expect(screen.getByRole("link", { name: /Review details/i })).toHaveAttribute(
      "href",
      "/breach-checker"
    );
    expect(
      screen.getByText(/Verified breach exposure detected on a checked or monitored email/i)
    ).toBeInTheDocument();
    expect(screen.getByText(/Change reused passwords on affected accounts/i)).toBeInTheDocument();
    expect(screen.getByText("Email Breach Monitoring")).toBeInTheDocument();
  });
});
