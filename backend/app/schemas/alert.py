from pydantic import BaseModel, Field


class AlertResponse(BaseModel):
    id: str
    severity: str
    category: str
    title: str
    message: str
    action_url: str | None = None
    details: dict = Field(default_factory=dict)
    is_read: bool
    is_resolved: bool
    created_at: str
    last_seen_at: str | None = None
    resolved_at: str | None = None

    class Config:
        from_attributes = True


class DashboardResponse(BaseModel):
    score: int
    score_breakdown: dict
    alerts_summary: dict  # {"high": int, "medium": int, "info": int}
    recent_alerts: list[AlertResponse]
    recommendations: list[str]
    demo_data_notice: str | None = None
