from typing import Dict, List, Optional
from pydantic import BaseModel, Field


DOMAIN_LABELS: Dict[str, str] = {
    "cyber": "Cibersegurança",
    "weather": "Meteorologia",
}

CATEGORY_LABELS: Dict[str, str] = {
    "port_scan": "Port Scan / Sondagem",
    "brute_force": "Força Bruta (SSH/Login)",
    "web_attack": "Ataque Web / Exploração",
    "ddos": "DDoS / Flood",
    "malware": "Malware / Botnet",
    "recon": "Reconhecimento / Scanner",
    "other": "Atividade Suspeita",
    "flood": "Cheias / Inundações",
    "storm": "Tempestade / Ciclone",
    "weather_other": "Aviso Meteorológico",
}

CATEGORY_DOMAINS: Dict[str, str] = {
    "port_scan": "cyber",
    "brute_force": "cyber",
    "web_attack": "cyber",
    "ddos": "cyber",
    "malware": "cyber",
    "recon": "cyber",
    "other": "cyber",
    "flood": "weather",
    "storm": "weather",
    "weather_other": "weather",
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
    domain: str = Field(default="cyber", description="cyber | weather")
    title: Optional[str] = None
    source: str
    category: str
    category_label: str
    severity: str = Field(description="low | medium | high | critical")
    confidence: int = Field(ge=0, le=100)
    reports: int = Field(ge=0, default=1)
    targets: int = Field(ge=0, default=0)
    observed_at: str = Field(description="ISO-8601 UTC timestamp")
    valid_until: Optional[str] = Field(default=None, description="ISO-8601 UTC expiry timestamp")
    description: str
    geo: GeoLocation


class AlertsResponse(BaseModel):
    generated_at: str
    last_sync_at: Optional[str] = None
    sync_interval_seconds: int
    sources: List[str]
    domains: Dict[str, str] = Field(default_factory=lambda: dict(DOMAIN_LABELS))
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
