from typing import Dict, List, Optional
from pydantic import BaseModel, Field


CATEGORY_LABELS: Dict[str, str] = {
    "port_scan": "Port Scan / Sondagem",
    "brute_force": "Força Bruta (SSH/Login)",
    "web_attack": "Ataque Web / Exploração",
    "ddos": "DDoS / Flood",
    "malware": "Malware / Botnet",
    "recon": "Reconhecimento / Scanner",
    "other": "Atividade Suspeita",
}


class GeoLocation(BaseModel):
    lat: float
    lon: float
    country_code: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    asn: Optional[str] = None
    org: Optional[str] = None


class ThreatAlert(BaseModel):
    id: str
    ip: str
    source: str
    category: str
    category_label: str
    severity: str = Field(description="low | medium | high | critical")
    confidence: int = Field(ge=0, le=100)
    reports: int = Field(ge=0, default=1)
    targets: int = Field(ge=0, default=0)
    observed_at: str = Field(description="ISO-8601 UTC timestamp")
    description: str
    geo: GeoLocation


class AlertsResponse(BaseModel):
    generated_at: str
    last_sync_at: Optional[str] = None
    sync_interval_seconds: int
    sources: List[str]
    categories: Dict[str, str]
    total: int
    alerts: List[ThreatAlert]


class HealthResponse(BaseModel):
    status: str
    last_sync_at: Optional[str] = None
    last_sync_error: Optional[str] = None
    sources_enabled: List[str]
    total_alerts: int
    cached_geoip_entries: int


class SyncResult(BaseModel):
    synced_at: str
    fetched_raw: int
    stored_alerts: int
    sources_used: List[str]
    errors: List[str]
