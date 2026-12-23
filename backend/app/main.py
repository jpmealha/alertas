from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import Settings, load_settings
from app.db import AlertDatabase, utc_now_iso
from app.geoip import GeoIPResolver
from app.models import CATEGORY_LABELS, DOMAIN_LABELS, AlertsResponse, HealthResponse, SyncResult
from app.sync import run_sync_cycle

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("alertas.api")

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    settings: Optional[Settings] = None,
    enable_background_sync: bool = True,
) -> FastAPI:
    cfg = settings or load_settings()
    db = AlertDatabase(cfg.db_path)
    resolver = GeoIPResolver(db=db, mmdb_path=cfg.geoip_mmdb_path, user_agent=cfg.user_agent)
    sync_lock_holder: Dict[str, Optional[asyncio.Lock]] = {"lock": None}

    def get_sync_lock() -> asyncio.Lock:
        lock = sync_lock_holder["lock"]
        if lock is None:
            lock = asyncio.Lock()
            sync_lock_holder["lock"] = lock
        return lock

    async def periodic_sync_worker() -> None:
        while True:
            try:
                async with get_sync_lock():
                    result = await run_sync_cycle(db=db, resolver=resolver, settings=cfg)
                    logger.info(
                        "Ciclo periódico concluído: %d eventos guardados (fontes=%s, erros=%d)",
                        result.stored_alerts,
                        result.sources_used,
                        len(result.errors),
                    )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.exception("Erro inesperado no ciclo periódico: %s", exc)
            await asyncio.sleep(cfg.sync_interval_seconds)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        task: Optional[asyncio.Task] = None
        if enable_background_sync:
            task = asyncio.create_task(periodic_sync_worker())
        yield
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    app = FastAPI(
        title="Alertas — API de Monitorização de Ameaças",
        version="1.0.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.state.settings = cfg
    app.state.db = db
    app.state.resolver = resolver

    @app.get("/api/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        last_err = db.get_meta("last_sync_error") or None
        return HealthResponse(
            status="ok",
            last_sync_at=db.get_meta("last_sync_at"),
            last_sync_error=last_err if last_err else None,
            sources_enabled=cfg.enabled_sources,
            total_alerts=db.count_alerts(),
            cached_geoip_entries=db.count_geoip_cache(),
        )

    async def _query_alerts(
        domain: Optional[str],
        category: Optional[str],
        source: Optional[str],
        severity: Optional[str],
        since_hours: Optional[int],
        limit: int,
    ) -> AlertsResponse:
        items = db.list_alerts(
            domain=domain,
            category=category,
            source=source,
            severity=severity,
            since_hours=since_hours,
            limit=limit,
        )
        return AlertsResponse(
            generated_at=utc_now_iso(),
            last_sync_at=db.get_meta("last_sync_at"),
            sync_interval_seconds=cfg.sync_interval_seconds,
            sources=cfg.enabled_sources,
            domains=DOMAIN_LABELS,
            categories=CATEGORY_LABELS,
            total=len(items),
            alerts=items,
        )

    @app.get("/api/alerts", response_model=AlertsResponse)
    @app.get("/api/alertas", response_model=AlertsResponse)
    async def list_alerts(
        domain: Optional[str] = Query(default=None, description="Filtrar por domínio (cyber, weather)"),
        category: Optional[str] = Query(default=None, description="Filtrar por categoria de alerta"),
        source: Optional[str] = Query(default=None, description="Filtrar por fonte (dshield, abuseipdb, otx, gdacs, demo)"),
        severity: Optional[str] = Query(default=None, description="Filtrar por severidade (low, medium, high, critical)"),
        since_hours: Optional[int] = Query(default=24, ge=1, le=168, description="Janela temporal em horas"),
        limit: int = Query(default=150, ge=1, le=500, description="Número máximo de alertas"),
    ) -> AlertsResponse:
        return await _query_alerts(domain, category, source, severity, since_hours, limit)

    @app.get("/api/alerts.geojson")
    async def alerts_geojson(
        domain: Optional[str] = Query(default=None),
        category: Optional[str] = Query(default=None),
        source: Optional[str] = Query(default=None),
        severity: Optional[str] = Query(default=None),
        since_hours: Optional[int] = Query(default=24, ge=1, le=168),
        limit: int = Query(default=150, ge=1, le=500),
    ) -> JSONResponse:
        items = db.list_alerts(
            domain=domain,
            category=category,
            source=source,
            severity=severity,
            since_hours=since_hours,
            limit=limit,
        )
        features = []
        for a in items:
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
        payload: Dict[str, Any] = {
            "type": "FeatureCollection",
            "generated_at": utc_now_iso(),
            "features": features,
        }
        return JSONResponse(content=payload, media_type="application/geo+json")

    @app.post("/api/sync", response_model=SyncResult)
    async def trigger_sync() -> SyncResult:
        async with get_sync_lock():
            return await run_sync_cycle(db=db, resolver=resolver, settings=cfg)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    async def web_dashboard():
        index_file = STATIC_DIR / "index.html"
        if index_file.exists():
            return FileResponse(str(index_file))
        return {"message": "Alertas API activa. Consultar /api/alerts ou /docs."}

    return app


app = create_app()
