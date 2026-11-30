import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import * as endpoints from "@/api/endpoints";
import type { ConnectedAccount, OAuthProviderInfo } from "@/api/types";
import { ConnectedAccountsCard } from "@/components/dashboard/ConnectedAccountsCard";
import ConnectedAccounts from "@/pages/ConnectedAccounts";

const mockAuthUser = {
  id: "user-1",
  email: "citizen@example.com",
  full_name: "Citizen User",
  is_active: true,
  is_verified: true,
  created_at: "2026-11-01T00:00:00Z",
};

vi.mock("@/context/AuthContext", () => ({
  useAuth: () => ({
    user: mockAuthUser,
    restoreSession: vi.fn().mockResolvedValue(mockAuthUser),
  }),
}));

vi.mock("@/api/endpoints", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/api/endpoints")>();
  return {
    ...actual,
    fetchOAuthProviders: vi.fn(),
    fetchConnectedAccounts: vi.fn(),
    refreshConnectedAccountHealth: vi.fn(),
    startGoogleOAuth: vi.fn(),
    startMicrosoftOAuth: vi.fn(),
    disconnectConnectedAccount: vi.fn(),
  };
});

const providers: OAuthProviderInfo[] = [
  { provider: "google", display_name: "Google", configured: true, scopes: ["openid", "email"] },
  { provider: "microsoft", display_name: "Microsoft", configured: true, scopes: ["openid", "email"] },
];

const accounts: ConnectedAccount[] = [
  {
    id: "acc-g",
    provider: "google",
    provider_email: "citizen@gmail.com",
    provider_email_verified: true,
    display_name: "Citizen Google",
    avatar_url: null,
    scopes: ["openid", "email"],
    status: "active",
    health_status: "healthy",
    last_successful_health_check_at: "2026-11-30T10:00:00Z",
    last_refresh_status: "skipped",
    created_at: "2026-11-01T10:00:00Z",
    updated_at: "2026-11-30T10:00:00Z",
    last_synced_at: null,
  },
  {
    id: "acc-m",
    provider: "microsoft",
    provider_email: "citizen@outlook.com",
    provider_email_verified: true,
    display_name: "Citizen Microsoft",
    avatar_url: null,
    scopes: ["openid", "email"],
    status: "active",
    health_status: "needs_reauth",
    last_successful_health_check_at: "2026-11-29T10:00:00Z",
    last_refresh_status: "failed",
    last_error_code: "refresh_token_revoked",
    created_at: "2026-11-01T10:00:00Z",
    updated_at: "2026-11-30T10:00:00Z",
    last_synced_at: null,
  },
];

describe("Connected Account Health Dashboard UI", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("renders healthy and needs-reconnect badges, refresh status, and unavailable-signal notice", () => {
    render(
      <MemoryRouter>
        <ConnectedAccountsCard
          providers={providers}
          accounts={accounts}
          loading={false}
          error={false}
        />
      </MemoryRouter>
    );

    expect(screen.getByText("Citizen Google")).toBeInTheDocument();
    expect(screen.getByText("Citizen Microsoft")).toBeInTheDocument();
    expect(screen.getByText("Healthy")).toBeInTheDocument();
    expect(screen.getByText("Needs Reconnection")).toBeInTheDocument();
    expect(screen.getByText(/Refresh: skipped/i)).toBeInTheDocument();
    expect(screen.getByText(/Refresh: failed/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Reconnect Microsoft account/i })).toHaveAttribute(
      "href",
      "/connected-accounts"
    );
    expect(
      screen.getByText(
        /Verified: OAuth connection status and token refresh health\. Unavailable: private sign-in history, active provider devices, and external MFA status\./i
      )
    ).toBeInTheDocument();
  });

  it("renders all five health states plus loading, empty, and error states in ConnectedAccountsCard", () => {
    const fiveStates: ConnectedAccount[] = [
      { ...accounts[0], id: "s1", display_name: "Acc Healthy", health_status: "healthy" },
      { ...accounts[0], id: "s2", display_name: "Acc Warning", health_status: "warning" },
      { ...accounts[0], id: "s3", display_name: "Acc Reauth", health_status: "needs_reauth" },
      { ...accounts[0], id: "s4", display_name: "Acc Disconnected", health_status: "disconnected" },
      { ...accounts[0], id: "s5", display_name: "Acc Unknown", health_status: "unknown" },
    ];

    const { rerender } = render(
      <MemoryRouter>
        <ConnectedAccountsCard providers={providers} accounts={fiveStates} loading={false} error={false} />
      </MemoryRouter>
    );

    expect(screen.getByText("Healthy")).toBeInTheDocument();
    expect(screen.getByText("Warning")).toBeInTheDocument();
    expect(screen.getByText("Needs Reconnection")).toBeInTheDocument();
    expect(screen.getByText("Disconnected")).toBeInTheDocument();
    expect(screen.getByText("Unknown")).toBeInTheDocument();

    rerender(
      <MemoryRouter>
        <ConnectedAccountsCard providers={providers} accounts={[]} loading={true} error={false} />
      </MemoryRouter>
    );
    expect(screen.getByText(/Loading connected accounts/i)).toBeInTheDocument();

    rerender(
      <MemoryRouter>
        <ConnectedAccountsCard providers={providers} accounts={[]} loading={false} error={true} />
      </MemoryRouter>
    );
    expect(screen.getByText(/Could not load connected accounts/i)).toBeInTheDocument();

    rerender(
      <MemoryRouter>
        <ConnectedAccountsCard providers={providers} accounts={[]} loading={false} error={false} />
      </MemoryRouter>
    );
    expect(screen.getByText(/No external accounts connected yet/i)).toBeInTheDocument();
  });

  it("supports refresh health, reconnect, and disconnect confirmation in ConnectedAccounts page", async () => {
    vi.mocked(endpoints.fetchOAuthProviders).mockResolvedValue(providers);
    vi.mocked(endpoints.fetchConnectedAccounts).mockResolvedValue(accounts);
    vi.mocked(endpoints.refreshConnectedAccountHealth).mockResolvedValue({
      ...accounts[1],
      health_status: "healthy",
      last_refresh_status: "succeeded",
      last_error_code: null,
    });
    vi.mocked(endpoints.startMicrosoftOAuth).mockResolvedValue({
      provider: "microsoft",
      authorization_url: "https://login.microsoftonline.com/mock",
      expires_at: "2026-11-30T11:00:00Z",
    });
    vi.mocked(endpoints.disconnectConnectedAccount).mockResolvedValue(
      {} as Awaited<ReturnType<typeof endpoints.disconnectConnectedAccount>>
    );

    const onRedirect = vi.fn();
    render(
      <MemoryRouter>
        <ConnectedAccounts onRedirect={onRedirect} />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Citizen Microsoft")).toBeInTheDocument();
    });
    expect(screen.getByText(/Your provider authorization was revoked or expired\./i)).toBeInTheDocument();

    const reconnectBtn = screen.getByRole("button", { name: "Reconnect" });
    fireEvent.click(reconnectBtn);
    await waitFor(() => {
      expect(endpoints.startMicrosoftOAuth).toHaveBeenCalledTimes(1);
      expect(onRedirect).toHaveBeenCalledWith("https://login.microsoftonline.com/mock");
    });

    const refreshButtons = screen.getAllByRole("button", { name: "Refresh health" });
    fireEvent.click(refreshButtons[1]);
    await waitFor(() => {
      expect(endpoints.refreshConnectedAccountHealth).toHaveBeenCalledWith("acc-m");
      expect(screen.getByText(/Verified health status for citizen@outlook\.com/i)).toBeInTheDocument();
    });

    const disconnectButtons = screen.getAllByRole("button", { name: "Disconnect" });
    fireEvent.click(disconnectButtons[0]);
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Confirm disconnect" }));
    await waitFor(() => {
      expect(endpoints.disconnectConnectedAccount).toHaveBeenCalledWith("acc-g");
    });
  });

  it("shows manual refresh loading state and rate-limit provider error explanation", async () => {
    let resolveRefresh!: (val: ConnectedAccount) => void;
    const pendingRefresh = new Promise<ConnectedAccount>((res) => {
      resolveRefresh = res;
    });
    vi.mocked(endpoints.fetchOAuthProviders).mockResolvedValue(providers);
    vi.mocked(endpoints.fetchConnectedAccounts).mockResolvedValue([
      {
        ...accounts[0],
        health_status: "warning",
        last_error_code: "provider_rate_limited",
      },
    ]);
    vi.mocked(endpoints.refreshConnectedAccountHealth).mockReturnValue(pendingRefresh);

    render(
      <MemoryRouter>
        <ConnectedAccounts />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/temporarily rate-limited verification requests/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Refresh health" }));
    expect(screen.getByRole("button", { name: "Refreshing…" })).toBeDisabled();

    resolveRefresh({
      ...accounts[0],
      health_status: "healthy",
      last_error_code: null,
    });
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Refresh health" })).toBeEnabled();
    });
  });
});
