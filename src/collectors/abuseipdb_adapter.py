"""
AbuseIPDB – blacklist of high-confidence abusive IPs. Requires API key (free tier).
GET https://api.abuseipdb.com/api/v2/blacklist
"""
import ipaddress
import logging
from datetime import datetime, timezone
from typing import List

import requests

from .base import BaseCollector
from src.models import NormalizedRecord

logger = logging.getLogger(__name__)

ABUSEIPDB_BLACKLIST_URL = "https://api.abuseipdb.com/api/v2/blacklist"


class AbuseIPDBAdapter(BaseCollector):
    def __init__(self, api_key: str | None = None, **kwargs):
        self._api_key = (api_key or "").strip() or None
        self._session = requests.Session()
        self._session.headers["User-Agent"] = "ThreatCollector/1.0 (OSINT pipeline)"
        if self._api_key:
            self._session.headers["Key"] = self._api_key
            self._session.headers["Accept"] = "application/json"

    @property
    def source_name(self) -> str:
        return "abuseipdb"

    def fetch(
        self,
        limit: int | None = None,
        confidence_minimum: int = 90,
        **kwargs,
    ) -> List[NormalizedRecord]:
        records: List[NormalizedRecord] = []
        if not self._api_key:
            logger.debug("AbuseIPDB: no API key, skipping")
            return records
        now = datetime.now(timezone.utc).isoformat()
        try:
            r = self._session.get(
                ABUSEIPDB_BLACKLIST_URL,
                params={"confidenceMinimum": confidence_minimum},
                timeout=60,
            )
            if r.status_code == 401:
                logger.warning("AbuseIPDB: invalid or missing API key")
                return records
            if r.status_code == 429:
                msg = "Rate limit exceeded. Free tier: 5 blacklist requests per day (resets midnight UTC). Try again tomorrow or upgrade at abuseipdb.com/pricing."
                try:
                    body = r.json()
                    if isinstance(body.get("errors"), list) and body["errors"]:
                        detail = body["errors"][0].get("detail") or body["errors"][0].get("message")
                        if detail:
                            msg = str(detail)[:200]
                except Exception:
                    pass
                logger.warning("AbuseIPDB: %s", msg)
                raise RuntimeError(msg)
            r.raise_for_status()
            data = r.json()
            items = data.get("data") or []
            if not isinstance(items, list):
                items = []
            seen = set()
            for item in items[: (limit or 10000)]:
                ip_str = None
                if isinstance(item, dict):
                    raw = item.get("ipAddress") or item.get("ip")
                    ip_str = str(raw).strip() if raw is not None else None
                if not ip_str or ip_str in seen:
                    continue
                try:
                    ip = ipaddress.ip_address(ip_str)
                except ValueError:
                    continue
                seen.add(ip_str)
                obs_type = "ipv6-addr" if ip.version == 6 else "ipv4-addr"
                score = item.get("abuseConfidenceScore") if isinstance(item, dict) else None
                records.append(
                    NormalizedRecord(
                        type=obs_type,
                        value=ip_str,
                        source=self.source_name,
                        source_id=ip_str[:64],
                        first_seen=now,
                        last_seen=now,
                        tags=["abuseipdb", "abusive", "blocklist"],
                        description=f"AbuseIPDB blacklist (confidence {score}%)" if score is not None else "AbuseIPDB blacklist",
                        raw={"abuseConfidenceScore": score} if score is not None else {},
                    )
                )
        except requests.RequestException as e:
            logger.warning("AbuseIPDB request failed: %s", e)
        except Exception as e:
            logger.exception("AbuseIPDB fetch failed: %s", e)
        return records
