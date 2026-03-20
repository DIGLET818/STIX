"""
Abuse.ch URLhaus collector.
Optional: ABUSE_CH_AUTH_KEY in env for higher limits.
"""
import logging
from datetime import datetime, timezone
from typing import List

import requests

from .base import BaseCollector
from src.models import NormalizedRecord

logger = logging.getLogger(__name__)

URLHAUS_RECENT = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
URLHAUS_LIMIT = 1000


class URLhausAdapter(BaseCollector):
    def __init__(self, auth_key: str | None = None):
        self._auth_key = auth_key
        self._session = requests.Session()
        # URLhaus API requires header "Auth-Key" (see https://urlhaus-api.abuse.ch/)
        if auth_key:
            self._session.headers["Auth-Key"] = auth_key.strip()

    @property
    def source_name(self) -> str:
        return "urlhaus"

    def fetch(self, limit: int | None = None, **kwargs) -> List[NormalizedRecord]:
        records: List[NormalizedRecord] = []
        try:
            r = self._session.get(URLHAUS_RECENT, timeout=30)
            r.raise_for_status()
            data = r.json()
            if not data.get("query_status") == "ok":
                logger.warning("URLhaus query_status: %s", data.get("query_status"))
                return records
            urls = data.get("urls", [])[: (limit or URLHAUS_LIMIT)]
            now = datetime.now(timezone.utc).isoformat()
            for u in urls:
                url_value = (u.get("url") or "").strip()
                if not url_value:
                    continue
                first_seen = u.get("date_added") or now
                records.append(
                    NormalizedRecord(
                        type="url",
                        value=url_value,
                        source=self.source_name,
                        source_id=u.get("id", ""),
                        first_seen=first_seen,
                        last_seen=first_seen,
                        tags=[t for t in (u.get("tags") or []) if t],
                        description=u.get("threat") or u.get("reporter"),
                        raw={
                            "url_status": u.get("url_status"),
                            "host": u.get("host"),
                            "file_hash": u.get("filehash"),
                        },
                    )
                )
        except requests.RequestException as e:
            logger.warning("URLhaus request failed: %s", e)
        except Exception as e:
            logger.exception("URLhaus fetch failed: %s", e)
        return records
