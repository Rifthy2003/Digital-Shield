"""
Breach monitoring provider interface.

Per the development rules: if no provider API key is configured, this
module returns an explicit "not configured" result. It never fabricates
breach data. Swap `HibpBreachProvider` for another implementation of
`BreachProvider` to change providers without touching calling code.
"""
import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from urllib.parse import quote

import httpx

from app.config import get_settings

HIBP_BREACH_API = "https://haveibeenpwned.com/api/v3/breachedaccount/{account}"


@dataclass
class BreachResult:
    configured: bool
    exposure_found: bool = False
    breach_count: int = 0
    breach_names: list[str] = field(default_factory=list)
    message: str = ""


@dataclass
class HibpMonitoringOutcome:
    """Structured HIBP check result for scheduled monitoring (never logs PII or secrets)."""

    outcome: str  # success | unconfigured | auth_error | rate_limited | temporary_error | unexpected_error
    breaches: list[dict] = field(default_factory=list)
    retry_after_seconds: int | None = None
    error_code: str | None = None


class BreachProvider(ABC):
    @abstractmethod
    async def check_email(self, email: str) -> BreachResult: ...


class UnconfiguredBreachProvider(BreachProvider):
    async def check_email(self, email: str) -> BreachResult:
        return BreachResult(
            configured=False,
            message=(
                "Live breach checking is not configured for this deployment "
                "(no HIBP_API_KEY set). No breach data is available — this is "
                "not the same as 'no breaches found'."
            ),
        )


class HibpBreachProvider(BreachProvider):
    def __init__(self, api_key: str):
        self._api_key = api_key

    async def check_email(self, email: str) -> BreachResult:
        headers = {"hibp-api-key": self._api_key, "user-agent": "InforaDigitalShield"}
        url = HIBP_BREACH_API.format(account=quote(email, safe=""))
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url, headers=headers, params={"truncateResponse": "true"})
            if resp.status_code == 404:
                return BreachResult(configured=True, exposure_found=False, message="No known breaches found.")
            resp.raise_for_status()
            breaches = resp.json()
            names = [b.get("Name", "unknown") for b in breaches]
            return BreachResult(
                configured=True,
                exposure_found=True,
                breach_count=len(names),
                breach_names=names,
                message=f"Found in {len(names)} known breach(es).",
            )

    def check_email_for_monitoring(
        self,
        email: str,
        *,
        timeout_seconds: float | None = None,
        http_client: httpx.Client | None = None,
    ) -> HibpMonitoringOutcome:
        """
        Synchronous, timeout-bounded HIBP Breach API lookup for background monitoring.
        Returns structured outcomes for 200, 404, 401/403, 429 (with Retry-After),
        5xx, timeouts, and network errors without raising on provider failures.
        """
        settings = get_settings()
        timeout = timeout_seconds if timeout_seconds is not None else settings.HIBP_REQUEST_TIMEOUT_SECONDS
        headers = {
            "hibp-api-key": self._api_key,
            "user-agent": "InforaDigitalShield/1.0",
        }
        url = HIBP_BREACH_API.format(account=quote(email, safe=""))

        def _do_request(client: httpx.Client) -> httpx.Response:
            return client.get(url, headers=headers, params={"truncateResponse": "false"})

        try:
            if http_client is not None:
                resp = _do_request(http_client)
            else:
                with httpx.Client(timeout=timeout) as client:
                    resp = _do_request(client)
        except httpx.TimeoutException:
            return HibpMonitoringOutcome(outcome="temporary_error", error_code="hibp_timeout")
        except httpx.RequestError:
            return HibpMonitoringOutcome(outcome="temporary_error", error_code="hibp_network_error")

        if resp.status_code == 200:
            try:
                payload = resp.json()
                breaches = payload if isinstance(payload, list) else []
            except ValueError:
                return HibpMonitoringOutcome(outcome="temporary_error", error_code="hibp_invalid_json")
            return HibpMonitoringOutcome(outcome="success", breaches=breaches)

        if resp.status_code == 404:
            return HibpMonitoringOutcome(outcome="success", breaches=[])

        if resp.status_code in (401, 403):
            return HibpMonitoringOutcome(outcome="auth_error", error_code="hibp_auth_error")

        if resp.status_code == 429:
            retry_after = 60
            raw_retry = resp.headers.get("Retry-After")
            if raw_retry:
                try:
                    retry_after = max(1, min(86400, int(float(raw_retry.strip()))))
                except ValueError:
                    retry_after = 60
            return HibpMonitoringOutcome(
                outcome="rate_limited",
                retry_after_seconds=retry_after,
                error_code="hibp_rate_limited",
            )

        if 500 <= resp.status_code < 600:
            return HibpMonitoringOutcome(outcome="temporary_error", error_code="hibp_upstream_error")

        return HibpMonitoringOutcome(
            outcome="unexpected_error",
            error_code=f"hibp_http_{resp.status_code}",
        )


def get_breach_provider() -> BreachProvider:
    settings = get_settings()
    if settings.HIBP_API_KEY:
        return HibpBreachProvider(settings.HIBP_API_KEY)
    return UnconfiguredBreachProvider()


def sha1_upper(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8")).hexdigest().upper()
