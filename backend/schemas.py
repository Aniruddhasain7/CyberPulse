from typing import Optional
from pydantic import BaseModel, Field


class MonitoringStartRequest(BaseModel):
    interface: Optional[str] = "default"
    mode: Optional[str] = None


class SettingsUpdateRequest(BaseModel):
    operatingMode: Optional[str] = None
    captureInterface: Optional[str] = None
    confidenceThreshold: Optional[float] = Field(default=None, ge=0.01, le=1.0)
    flowIdleTimeout: Optional[int] = Field(default=None, ge=1, le=300)
    promiscuousMode: Optional[bool] = None
    assetCriticality: Optional[str] = None
    collectWindowsLogs: Optional[bool] = None
    collectNetworkFlows: Optional[bool] = None
    collectProcessEvents: Optional[bool] = None
    correlationWindowSec: Optional[int] = Field(default=None, ge=10, le=3600)
    autoRecommendRemediation: Optional[bool] = None
    verificationThresholdPct: Optional[float] = Field(default=None, ge=10.0, le=100.0)
    popupNotificationsEnabled: Optional[bool] = None
    desktopNotificationsEnabled: Optional[bool] = None
    notificationMinRiskScore: Optional[int] = Field(default=None, ge=0, le=100)
    popupAutoDismissSec: Optional[int] = Field(default=None, ge=0, le=60)
    soundAlertsEnabled: Optional[bool] = None


class IncidentStatusUpdateRequest(BaseModel):
    status: str
    notes: Optional[str] = None


class RemediationApproveRequest(BaseModel):
    approved: bool = True
    actor: str = "analyst"
    notes: Optional[str] = None


class RemediationExecuteRequest(BaseModel):
    use_test_harness: bool = False
    actor: str = "analyst"


class VerificationRunRequest(BaseModel):
    remediation_action_id: Optional[int] = None
    simulate_outcome: str = "auto"  # "auto" | "reduced" | "continuing"
    measurement_window_sec: int = Field(default=5, ge=1, le=60)


class DemoSimulatorRunRequest(BaseModel):
    scenario: str
    target_ip: Optional[str] = "198.51.100.42"
    target_port: Optional[int] = 4444
    event_count: int = Field(default=5, ge=1, le=30)


class ModeSwitchRequest(BaseModel):
    mode: str  # "live" | "demo"
