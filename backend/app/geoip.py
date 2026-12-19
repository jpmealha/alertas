from __future__ import annotations

import logging
from typing import Dict, List, Optional

import httpx

from app.db import AlertDatabase
from app.models import GeoLocation

logger = logging.getLogger("alertas.geoip")

IP_API_BATCH_URL = (
    "http://ip-api.com/batch?fields=status,query,country,countryCode,city,lat,lon,as,org"
)


class GeoIPResolver:
    """Resolve IPs para coordenadas aproximadas usando cache SQLite, MMDB local (opcional) ou ip-api.com."""

    def __init__(
        self,
        db: AlertDatabase,
        mmdb_path: Optional[str] = None,
        user_agent: str = "AlertasThreatMap/1.0",
    ) -> None:
        self.db = db
        self.mmdb_path = mmdb_path
        self.user_agent = user_agent
        self._mmdb_reader = None
        if mmdb_path:
            try:
                import geoip2.database  # type: ignore

                self._mmdb_reader = geoip2.database.Reader(mmdb_path)
                logger.info("Base GeoIP MMDB carregada: %s", mmdb_path)
            except Exception as exc:
                logger.warning("Não foi possível abrir GEOIP_MMDB_PATH=%s: %s", mmdb_path, exc)

    def _resolve_from_mmdb(self, ips: List[str]) -> Dict[str, GeoLocation]:
        if not self._mmdb_reader:
            return {}
        resolved: Dict[str, GeoLocation] = {}
        for ip in ips:
            try:
                rec = self._mmdb_reader.city(ip)
                lat = rec.location.latitude
                lon = rec.location.longitude
                if lat is not None and lon is not None:
                    resolved[ip] = GeoLocation(
                        lat=float(lat),
                        lon=float(lon),
                        country_code=rec.country.iso_code,
                        country=rec.country.name,
                        city=rec.city.name,
                    )
            except Exception:
                continue
        return resolved

    async def _resolve_from_ip_api_batch(
        self, client: httpx.AsyncClient, ips: List[str]
    ) -> Dict[str, GeoLocation]:
        resolved: Dict[str, GeoLocation] = {}
        # ip-api.com aceita até 100 IPs por pedido batch
        for i in range(0, len(ips), 100):
            chunk = ips[i : i + 100]
            try:
                resp = await client.post(
                    IP_API_BATCH_URL,
                    json=[{"query": ip} for ip in chunk],
                    headers={"User-Agent": self.user_agent},
                    timeout=12.0,
                )
                resp.raise_for_status()
                items = resp.json()
                if not isinstance(items, list):
                    continue
                for item in items:
                    if not isinstance(item, dict) or item.get("status") != "success":
                        continue
                    query_ip = item.get("query")
                    lat = item.get("lat")
                    lon = item.get("lon")
                    if not query_ip or lat is None or lon is None:
                        continue
                    as_field = item.get("as") or ""
                    asn = as_field.split(" ", 1)[0] if as_field.startswith("AS") else None
                    resolved[str(query_ip)] = GeoLocation(
                        lat=float(lat),
                        lon=float(lon),
                        country_code=item.get("countryCode"),
                        country=item.get("country"),
                        city=item.get("city") or None,
                        asn=asn,
                        org=item.get("org") or None,
                    )
            except Exception as exc:
                logger.warning("Falha na consulta batch GeoIP (ip-api.com): %s", exc)
        return resolved

    async def _resolve_from_ipwhois(
        self, client: httpx.AsyncClient, ips: List[str]
    ) -> Dict[str, GeoLocation]:
        resolved: Dict[str, GeoLocation] = {}
        # Limitar fallback individual para não bloquear o ciclo
        for ip in ips[:15]:
            try:
                resp = await client.get(
                    f"https://ipwho.is/{ip}",
                    headers={"User-Agent": self.user_agent},
                    timeout=6.0,
                )
                resp.raise_for_status()
                data = resp.json()
                if not isinstance(data, dict) or not data.get("success"):
                    continue
                lat = data.get("latitude")
                lon = data.get("longitude")
                if lat is None or lon is None:
                    continue
                conn_info = data.get("connection") or {}
                asn_num = conn_info.get("asn")
                resolved[ip] = GeoLocation(
                    lat=float(lat),
                    lon=float(lon),
                    country_code=data.get("country_code"),
                    country=data.get("country"),
                    city=data.get("city") or None,
                    asn=f"AS{asn_num}" if asn_num else None,
                    org=conn_info.get("org") or conn_info.get("isp") or None,
                )
            except Exception:
                continue
        return resolved

    async def resolve_many(
        self, ips: List[str], client: Optional[httpx.AsyncClient] = None
    ) -> Dict[str, GeoLocation]:
        unique_ips = list(dict.fromkeys(ips))
        if not unique_ips:
            return {}

        resolved = self.db.get_geoip_batch(unique_ips)
        missing = [ip for ip in unique_ips if ip not in resolved]
        if not missing:
            return resolved

        newly_resolved: Dict[str, GeoLocation] = {}

        if self._mmdb_reader:
            mmdb_hits = self._resolve_from_mmdb(missing)
            newly_resolved.update(mmdb_hits)
            missing = [ip for ip in missing if ip not in newly_resolved]

        if missing:
            owns_client = client is None
            http_client = client or httpx.AsyncClient()
            try:
                batch_hits = await self._resolve_from_ip_api_batch(http_client, missing)
                newly_resolved.update(batch_hits)
                still_missing = [ip for ip in missing if ip not in newly_resolved]
                if still_missing and not batch_hits:
                    fallback_hits = await self._resolve_from_ipwhois(http_client, still_missing)
                    newly_resolved.update(fallback_hits)
            finally:
                if owns_client:
                    await http_client.aclose()

        if newly_resolved:
            self.db.put_geoip_batch(newly_resolved)
            resolved.update(newly_resolved)

        return resolved
