from __future__ import annotations

import argparse
import asyncio
import json
import logging
import shutil
from pathlib import Path
from typing import Any, Dict

from app.config import Settings, load_settings
from app.db import AlertDatabase, utc_now_iso
from app.geoip import GeoIPResolver
from app.models import CATEGORY_LABELS, DOMAIN_LABELS, AlertsResponse, HealthResponse
from app.sync import run_sync_cycle

logger = logging.getLogger("alertas.export_static")
STATIC_DIR = Path(__file__).resolve().parent / "static"


def build_geojson_payload(alerts: list) -> Dict[str, Any]:
    features = []
    for a in alerts:
        features.append(
            {
                "type": "Feature",
                "id": a.id,
                "geometry": {
                    "type": "Point",
                    "coordinates": [a.geo.lon, a.geo.lat],
                },
                "properties": {
                    "id": a.id,
                    "ip": a.ip,
                    "domain": a.domain,
                    "title": a.title or a.ip,
                    "source": a.source,
                    "category": a.category,
                    "category_label": a.category_label,
                    "severity": a.severity,
                    "confidence": a.confidence,
                    "reports": a.reports,
                    "targets": a.targets,
                    "observed_at": a.observed_at,
                    "valid_until": a.valid_until,
                    "description": a.description,
                    "country": a.geo.country,
                    "country_code": a.geo.country_code,
                    "city": a.geo.city,
                    "asn": a.geo.asn,
                    "org": a.geo.org,
                },
            }
        )
    return {
        "type": "FeatureCollection",
        "generated_at": utc_now_iso(),
        "features": features,
    }


def export_static_site(
    db: AlertDatabase,
    settings: Settings,
    out_dir: Path,
    limit: int = 300,
) -> Path:
    """Exporta os ficheiros estáticos (HTML + JSON + GeoJSON) prontos para GitHub Pages."""
    out_dir.mkdir(parents=True, exist_ok=True)
    api_dir = out_dir / "api"
    api_dir.mkdir(parents=True, exist_ok=True)

    # Exporta a janela completa de retenção; clientes web/Android filtram por 6h/24h/48h localmente
    alerts = db.list_alerts(since_hours=settings.retention_hours, limit=limit)
    now = utc_now_iso()
    last_sync_at = db.get_meta("last_sync_at") or now
    last_err = db.get_meta("last_sync_error") or None

    alerts_payload = AlertsResponse(
        generated_at=now,
        last_sync_at=last_sync_at,
        sync_interval_seconds=settings.sync_interval_seconds,
        sources=settings.enabled_sources,
        domains=DOMAIN_LABELS,
        categories=CATEGORY_LABELS,
        total=len(alerts),
        alerts=alerts,
    )
    health_payload = HealthResponse(
        status="ok",
        last_sync_at=last_sync_at,
        last_sync_error=last_err if last_err else None,
        sources_enabled=settings.enabled_sources,
        total_alerts=db.count_alerts(),
        cached_geoip_entries=db.count_geoip_cache(),
    )
    geojson_payload = build_geojson_payload(alerts)

    alerts_json = alerts_payload.model_dump_json(indent=2)
    (api_dir / "alerts.json").write_text(alerts_json, encoding="utf-8")
    (api_dir / "alertas.json").write_text(alerts_json, encoding="utf-8")
    (api_dir / "health.json").write_text(health_payload.model_dump_json(indent=2), encoding="utf-8")
    (api_dir / "alerts.geojson").write_text(
        json.dumps(geojson_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    index_src = STATIC_DIR / "index.html"
    if index_src.exists():
        shutil.copyfile(index_src, out_dir / "index.html")

    # Evita processamento Jekyll no GitHub Pages
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")
    return out_dir


async def sync_and_export(out_dir: Path, settings: Settings, skip_sync: bool = False) -> Path:
    db = AlertDatabase(settings.db_path)
    if not skip_sync:
        resolver = GeoIPResolver(
            db=db,
            mmdb_path=settings.geoip_mmdb_path,
            user_agent=settings.user_agent,
        )
        result = await run_sync_cycle(db=db, resolver=resolver, settings=settings)
        logger.info(
            "Sincronização concluída: %d alertas guardados (fontes=%s, erros=%d)",
            result.stored_alerts,
            result.sources_used,
            len(result.errors),
        )
    return export_static_site(db=db, settings=settings, out_dir=out_dir)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    parser = argparse.ArgumentParser(
        description="Sincroniza alertas e exporta o site estático para GitHub Pages."
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("dist"),
        help="Directório de saída para o site estático (por defeito: dist)",
    )
    parser.add_argument(
        "--skip-sync",
        action="store_true",
        help="Exportar apenas a partir da cache SQLite actual sem consultar APIs externas",
    )
    args = parser.parse_args()

    settings = load_settings()
    out_path = asyncio.run(sync_and_export(args.out, settings, skip_sync=args.skip_sync))
    logger.info("Site estático exportado com sucesso para: %s", out_path.resolve())


if __name__ == "__main__":
    main()
