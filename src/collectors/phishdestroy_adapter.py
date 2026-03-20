"""
PhishDestroy API – free phishing & scam threat intel, no API key.
Feed: GET https://api.destroy.tools/v1/feed/{list}
Lists: primary, community, primary_active, community_active
"""
import logging
from datetime import datetime, timezone
from typing import List

import requests

from .base import BaseCollector
from src.models import NormalizedRecord

logger = logging.getLogger(__name__)

PHISHDESTROY_FEED_URL = "https://api.destroy.tools/v1/feed/primary"


class PhishDestroyAdapter(BaseCollector):
    def __init__(self, **kwargs):
        self._session = requests.Session()
        self._session.headers["User-Agent"] = "ThreatCollector/1.0 (OSINT pipeline)"

    @property
    def source_name(self) -> str:
        return "phishdestroy"

    def fetch(self, limit: int | None = None, list_name: str = "primary", **kwargs) -> List[NormalizedRecord]:
        records: List[NormalizedRecord] = []
        now = datetime.now(timezone.utc).isoformat()
        try:
            url = f"https://api.destroy.tools/v1/feed/{list_name}" if list_name else PHISHDESTROY_FEED_URL
            r = self._session.get(url, timeout=90)
            r.raise_for_status()
            data = r.json()
            domains = data.get("domains", [])
            if not isinstance(domains, list):
                domains = []
            seen = set()
            for d in domains[: (limit or 5000)]:
                domain = (d if isinstance(d, str) else str(d)).strip().lower()
                if not domain or domain in seen:
                    continue
                seen.add(domain)
                records.append(
                    NormalizedRecord(
                        type="domain-name",
                        value=domain,
                        source=self.source_name,
                        source_id=domain[:64],
                        first_seen=now,
                        last_seen=now,
                        tags=["phishing", "phishdestroy"],
                        description="PhishDestroy blocklist (no API key)",
                        raw={"list": data.get("list", list_name)},
                    )
                )
        except requests.RequestException as e:
            logger.warning("PhishDestroy request failed: %s", e)
        except Exception as e:
            logger.exception("PhishDestroy fetch failed: %s", e)
        return records
