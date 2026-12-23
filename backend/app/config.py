from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from dotenv import load_dotenv

load_dotenv()


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on", "sim")


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    db_path: Path
    sync_interval_seconds: int
    retention_hours: int
    enable_dshield: bool
    dshield_limit: int
    abuseipdb_api_key: Optional[str]
    otx_api_key: Optional[str]
    geoip_mmdb_path: Optional[str]
    seed_demo_on_empty: bool
    user_agent: str = "AlertasThreatMap/1.0 (+https://alertas.local)"
    enable_gdacs: bool = True
    gdacs_lookback_days: int = 7

    @property
    def enabled_sources(self) -> List[str]:
        sources: List[str] = []
        if self.enable_dshield:
            sources.append("dshield")
        if self.abuseipdb_api_key:
            sources.append("abuseipdb")
        if self.otx_api_key:
            sources.append("otx")
        if self.enable_gdacs:
            sources.append("gdacs")
        return sources


def load_settings() -> Settings:
    base_dir = Path(__file__).resolve().parent.parent
    raw_db = os.getenv("ALERTAS_DB_PATH", "data/alertas.db")
    db_path = Path(raw_db)
    if not db_path.is_absolute():
        db_path = base_dir / db_path

    return Settings(
        host=os.getenv("ALERTAS_HOST", "0.0.0.0"),
        port=int(os.getenv("ALERTAS_PORT", "8000")),
        db_path=db_path,
        sync_interval_seconds=max(60, int(os.getenv("ALERTAS_SYNC_INTERVAL_SECONDS", "900"))),
        retention_hours=max(1, int(os.getenv("ALERTAS_RETENTION_HOURS", "48"))),
        enable_dshield=_env_bool("ALERTAS_ENABLE_DSHIELD", True),
        dshield_limit=max(5, min(100, int(os.getenv("ALERTAS_DSHIELD_LIMIT", "35")))),
        abuseipdb_api_key=(os.getenv("ABUSEIPDB_API_KEY") or "").strip() or None,
        otx_api_key=(os.getenv("OTX_API_KEY") or "").strip() or None,
        geoip_mmdb_path=(os.getenv("GEOIP_MMDB_PATH") or "").strip() or None,
        seed_demo_on_empty=_env_bool("ALERTAS_SEED_DEMO_ON_EMPTY", True),
        enable_gdacs=_env_bool("ALERTAS_ENABLE_GDACS", True),
        gdacs_lookback_days=max(1, min(30, int(os.getenv("ALERTAS_GDACS_LOOKBACK_DAYS", "7")))),
    )
