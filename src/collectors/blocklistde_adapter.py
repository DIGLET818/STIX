"""
Blocklist.de – attacker IPs (and some IPv6) from the last N seconds.
No API key. Use time=3600 for last hour (API requires "young" timestamp).
"""
import ipaddress
import logging
from datetime import datetime, timezone
from typing import List

import requests

from .base import BaseCollector
from src.models import NormalizedRecord

logger = logging.getLogger(__name__)

BLOCKLISTDE_URL = "https://api.blocklist.de/getlast.php"


class BlocklistDeAdapter(BaseCollector):
    def __init__(self, **kwargs):
        self._session = requests.Session()
        self._session.headers["User-Agent"] = "ThreatCollector/1.0 (OSINT pipeline)"

    @property
    def source_name(self) -> str:
        return "blocklistde"

    def fetch(self, limit: int | None = None, time_seconds: int = 3600, **kwargs) -> List[NormalizedRecord]:
        records: List[NormalizedRecord] = []
        now = datetime.now(timezone.utc).isoformat()
        try:
            r = self._session.get(
                BLOCKLISTDE_URL,
                params={"time": time_seconds, "format": "json"},
                timeout=60,
            )
            # API may return plain text (one IP per line) when format=json is ignored
            text = r.text.strip()
            lines = text.splitlines()
            seen = set()
            for line in lines:
                ip_str = line.strip()
                if not ip_str or ip_str.startswith("#") or "ERROR" in ip_str or "Help:" in ip_str:
                    continue
                try:
                    ip = ipaddress.ip_address(ip_str)
                except ValueError:
                    continue
                if ip_str in seen:
                    continue
                seen.add(ip_str)
                obs_type = "ipv6-addr" if ip.version == 6 else "ipv4-addr"
                records.append(
                    NormalizedRecord(
                        type=obs_type,
                        value=ip_str,
                        source=self.source_name,
                        source_id=ip_str[:64],
                        first_seen=now,
                        last_seen=now,
                        tags=["blocklist", "attacker", "blocklist.de"],
                        description="Blocklist.de attacker IP (last hour)",
                        raw={"time_seconds": time_seconds},
                    )
                )
                if limit and len(records) >= limit:
                    break
        except requests.RequestException as e:
            logger.warning("Blocklist.de request failed: %s", e)
        except Exception as e:
            logger.exception("Blocklist.de fetch failed: %s", e)
        return records
