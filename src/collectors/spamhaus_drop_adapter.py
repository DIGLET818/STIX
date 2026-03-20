"""
Spamhaus DROP – Don't Route Or Peer list. Hijacked/abused IP ranges.
No API key. Free feed: https://www.spamhaus.org/drop/
"""
import logging
import re
from datetime import datetime, timezone
from typing import List

import requests

from .base import BaseCollector
from src.models import NormalizedRecord

logger = logging.getLogger(__name__)

SPAMHAUS_DROP_URL = "https://www.spamhaus.org/drop/drop.txt"
# Optional: EDROP (extended) - https://www.spamhaus.org/drop/edrop.txt

# Line format: "1.2.3.0/24 ; SBL123456" or "1.2.3.0/24"
CIDR_RE = re.compile(r"^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:/[0-9]{1,2})?)\s*(?:;|$)")


class SpamhausDropAdapter(BaseCollector):
    @property
    def source_name(self) -> str:
        return "spamhausdrop"

    def fetch(self, limit: int | None = None, **kwargs) -> List[NormalizedRecord]:
        records: List[NormalizedRecord] = []
        now = datetime.now(timezone.utc).isoformat()
        try:
            r = requests.get(SPAMHAUS_DROP_URL, timeout=60)
            r.raise_for_status()
            seen = set()
            for line in r.text.splitlines():
                line = line.strip()
                if not line or line.startswith(";"):
                    continue
                m = CIDR_RE.match(line)
                if not m:
                    continue
                cidr = m.group(1).strip()
                if not cidr or cidr in seen:
                    continue
                seen.add(cidr)
                records.append(
                    NormalizedRecord(
                        type="ipv4-addr",
                        value=cidr,
                        source=self.source_name,
                        source_id=cidr[:64],
                        first_seen=now,
                        last_seen=now,
                        tags=["spamhaus", "drop", "hijacked", "blocklist"],
                        description="Spamhaus DROP – do not route/peer",
                        raw={},
                    )
                )
                if limit and len(records) >= limit:
                    break
        except requests.RequestException as e:
            logger.warning("Spamhaus DROP request failed: %s", e)
        except Exception as e:
            logger.exception("Spamhaus DROP fetch failed: %s", e)
        return records
