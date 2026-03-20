"""
Binary Defense – free IP banlist (no API key). Plain text, one IPv4 per line.
Feed: https://www.binarydefense.com/banlist.txt
"""
import ipaddress
import logging
from datetime import datetime, timezone
from typing import List

import requests

from .base import BaseCollector
from src.models import NormalizedRecord

logger = logging.getLogger(__name__)

BINARYDEFENSE_BANLIST_URL = "https://www.binarydefense.com/banlist.txt"


class BinaryDefenseAdapter(BaseCollector):
    def __init__(self, **kwargs):
        self._session = requests.Session()
        self._session.headers["User-Agent"] = "ThreatCollector/1.0 (OSINT pipeline)"

    @property
    def source_name(self) -> str:
        return "binarydefense"

    def fetch(self, limit: int | None = None, **kwargs) -> List[NormalizedRecord]:
        records: List[NormalizedRecord] = []
        now = datetime.now(timezone.utc).isoformat()
        try:
            r = self._session.get(BINARYDEFENSE_BANLIST_URL, timeout=60)
            r.raise_for_status()
            lines = r.text.strip().splitlines()
            seen = set()
            for line in lines:
                ip_str = line.strip().split("#")[0].strip()
                if not ip_str:
                    continue
                try:
                    ip = ipaddress.ip_address(ip_str)
                except ValueError:
                    continue
                if ip.version != 4:
                    continue
                if ip_str in seen:
                    continue
                seen.add(ip_str)
                records.append(
                    NormalizedRecord(
                        type="ipv4-addr",
                        value=ip_str,
                        source=self.source_name,
                        source_id=ip_str,
                        first_seen=now,
                        last_seen=now,
                        tags=["binarydefense", "banlist", "malicious"],
                        description="Binary Defense IP banlist (free)",
                        raw={},
                    )
                )
                if limit and len(records) >= limit:
                    break
        except requests.RequestException as e:
            logger.warning("Binary Defense request failed: %s", e)
        except Exception as e:
            logger.exception("Binary Defense fetch failed: %s", e)
        return records
