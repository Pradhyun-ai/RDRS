from pydantic import BaseModel, Field
from typing import Optional

class HealthResponse(BaseModel):
    status: str
    application: str

class StatusResponse(BaseModel):
    threat_score: int
    threat_level: str
    triggered_signals: list[str]
    monitoring_window_seconds: int

class ScanResponse(BaseModel):
    score: int
    threat_level: str
    triggered_signals: list[str]
    message: str

class SettingsRequest(BaseModel):
    window_seconds: Optional[int] = Field(default=None, ge=1, le=3600)
    modified_files_per_minute: Optional[int] = Field(default=None, ge=1)
    rename_count: Optional[int] = Field(default=None, ge=1)
    extension_change_count: Optional[int] = Field(default=None, ge=1)

class SettingsResponse(BaseModel):
    message: str
    updated_settings: dict
