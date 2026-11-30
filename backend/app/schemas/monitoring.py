"""
Pydantic schemas for Continuous Breach Monitoring API (Task 4.2).
Never exposes `encrypted_email` or `email_hash`.
"""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, EmailStr


class MonitoringSubscriptionCreateRequest(BaseModel):
    email: EmailStr
    consent_given: bool


class MonitoringCapabilityResponse(BaseModel):
    hibp_configured: bool
    monitoring_operational: bool
    message: str


class MonitoringSubscriptionResponse(BaseModel):
    id: str
    masked_email: str
    source: str
    status: str
    is_enabled: bool
    consent_given: bool
    consent_at: datetime
    last_checked_at: datetime | None = None
    last_successful_check_at: datetime | None = None
    next_check_at: datetime | None = None
    last_breach_count: int | None = None
    last_error_code: str | None = None
    created_at: datetime
    updated_at: datetime
    capability: MonitoringCapabilityResponse


class MonitoringSubscriptionListResponse(BaseModel):
    capability: MonitoringCapabilityResponse
    subscriptions: list[MonitoringSubscriptionResponse]
