from __future__ import annotations

import asyncio
import logging
from typing import Dict, List, Optional

import httpx

from app.collectors import (
    RawThreatEvent,
    build_demo_alerts,
    fetch_abuseipdb,
    fetch_dshield,
    fetch_gdacs_weather,
    fetch_otx,
)
from app.config import Settings, load_settings
from app.db import AlertDatabase, utc_now_iso
from app.geoip import GeoIPResolver
from app.models import CATEGORY_LABELS, SyncResult, ThreatAlert

logger = logging.getLogger("alertas.sync")


async def run_sync_cycle(
    db: AlertDatabase,
    resolver: GeoIPResolver,
    settings: Settings,
    client: Optional[httpx.AsyncClient] = None,
) -> SyncResult:
    """Consulta as APIs activas (cibersegurança + meteorologia), enriquece com GeoIP e actualiza a base SQLite."""
    errors: List[str] = []
    sources_used: List[str] = []
    raw_events: List[RawThreatEvent] = []
    weather_alerts: List[ThreatAlert] = []
    refreshed_weather_sources: List[str] = []

    owns_client = client is None
    http_client = client or httpx.AsyncClient()

    try:
        if settings.enable_dshield:
            try:
                dshield_events = await fetch_dshield(http_client, settings)
                raw_events.extend(dshield_events)
                sources_used.append("dshield")
            except Exception as exc:
                msg = f"dshield: {exc}"
                logger.warning("Erro ao consultar DShield: %s", exc)
                errors.append(msg)

        if settings.abuseipdb_api_key:
            try:
                abuse_events = await fetch_abuseipdb(http_client, settings)
                raw_events.extend(abuse_events)
                sources_used.append("abuseipdb")
            except Exception as exc:
                msg = f"abuseipdb: {exc}"
                logger.warning("Erro ao consultar AbuseIPDB: %s", exc)
                errors.append(msg)

        if settings.otx_api_key:
            try:
                otx_events = await fetch_otx(http_client, settings)
                raw_events.extend(otx_events)
                sources_used.append("otx")
            except Exception as exc:
                msg = f"otx: {exc}"
                logger.warning("Erro ao consultar AlienVault OTX: %s", exc)
                errors.append(msg)

        if settings.enable_gdacs:
            try:
                gdacs_events = await fetch_gdacs_weather(http_client, settings)
                weather_alerts.extend(gdacs_events)
                sources_used.append("gdacs")
                refreshed_weather_sources.append("gdacs")
            except Exception as exc:
                msg = f"gdacs: {exc}"
                logger.warning("Erro ao consultar GDACS: %s", exc)
                errors.append(msg)

        # Deduplicação por (source, ip) preservando o evento com mais registos
        deduped: Dict[str, RawThreatEvent] = {}
        for ev in raw_events:
            key = f"{ev.source}:{ev.ip}"
            existing = deduped.get(key)
            if existing is None or ev.reports > existing.reports:
                deduped[key] = ev

        unique_events = list(deduped.values())
        geo_map = await resolver.resolve_many([e.ip for e in unique_events], client=http_client)

        alerts_to_store: List[ThreatAlert] = []
        for ev in unique_events:
            geo = geo_map.get(ev.ip)
            if geo is None:
                continue
            alerts_to_store.append(
                ThreatAlert(
                    id=f"{ev.source}:{ev.ip}",
                    ip=ev.ip,
                    domain="cyber",
                    title=ev.ip,
                    source=ev.source,
                    category=ev.category,
                    category_label=CATEGORY_LABELS.get(ev.category, CATEGORY_LABELS["other"]),
                    severity=ev.severity,
                    confidence=ev.confidence,
                    reports=ev.reports,
                    targets=ev.targets,
                    observed_at=ev.observed_at,
                    description=ev.description,
                    geo=geo,
                )
            )

        # Remove eventuais avisos legados do IPMA e actualiza os avisos globais GDACS
        db.delete_alerts_by_source("ipma")
        for weather_src in refreshed_weather_sources:
            db.delete_alerts_by_source(weather_src)

        alerts_to_store.extend(weather_alerts)

        stored = 0
        if alerts_to_store:
            stored = db.upsert_alerts(alerts_to_store, clear_demo=True)
        elif settings.seed_demo_on_empty and db.count_alerts() == 0:
            demo_alerts = build_demo_alerts()
            stored = db.upsert_alerts(demo_alerts, clear_demo=False)
            sources_used.append("demo")

        db.prune_old_alerts(settings.retention_hours)

        now = utc_now_iso()
        db.set_meta("last_sync_at", now)
        db.set_meta("last_sync_error", "; ".join(errors) if errors else "")

        return SyncResult(
            synced_at=now,
            fetched_raw=len(raw_events) + len(weather_alerts),
            stored_alerts=stored,
            sources_used=sources_used,
            errors=errors,
        )
    finally:
        if owns_client:
            await http_client.aclose()


def main() -> None:
    """Executa um único ciclo de sincronização (útil para cron ou GitHub Actions)."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = load_settings()
    db = AlertDatabase(settings.db_path)
    resolver = GeoIPResolver(db=db, mmdb_path=settings.geoip_mmdb_path, user_agent=settings.user_agent)
    result = asyncio.run(run_sync_cycle(db=db, resolver=resolver, settings=settings))
    logger.info("Sincronização concluída: %s", result.model_dump())


if __name__ == "__main__":
    main()
