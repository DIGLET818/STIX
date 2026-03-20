"""
OpenPhish free community feed.
No API key. Feed: newline-separated phishing URLs.
"""
import logging
from datetime import datetime, timezone
from typing import List

import requests

from .base import BaseCollector
from src.models import NormalizedRecord

logger = logging.getLogger(__name__)

# Official feed (or GitHub mirror if needed)
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
# Fallback: community feed
OPENPHISH_FEED_ALT = "https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt"


class OpenPhishAdapter(BaseCollector):
    def __init__(self, **kwargs):
        self._session = requests.Session()
        self._session.headers["User-Agent"] = "ThreatCollector/1.0 (OSINT pipeline)"

    @property
    def source_name(self) -> str:
        return "openphish"

    def fetch(self, limit: int | None = None, **kwargs) -> List[NormalizedRecord]:
        records: List[NormalizedRecord] = []
        now = datetime.now(timezone.utc).isoformat()
        try:
            r = self._session.get(OPENPHISH_FEED_URL, timeout=45)
            if r.status_code != 200:
                r = self._session.get(OPENPHISH_FEED_ALT, timeout=45)
            r.raise_for_status()
            lines = r.text.strip().splitlines()
            seen = set()
            for line in lines:
                url = (line.strip()).split("#")[0].strip()
                if not url or not url.startswith(("http://", "https://")):
                    continue
                if url in seen:
                    continue
                seen.add(url)
                records.append(
                    NormalizedRecord(
                        type="url",
                        value=url,
                        source=self.source_name,
                        source_id=url[:64],
                        first_seen=now,
                        last_seen=now,
                        tags=["phishing", "openphish"],
                        description="OpenPhish community feed",
                        raw={},
                    )
                )
                if limit and len(records) >= limit:
                    break
        except requests.RequestException as e:
            logger.warning("OpenPhish request failed: %s", e)
        except Exception as e:
            logger.exception("OpenPhish fetch failed: %s", e)
        return records
