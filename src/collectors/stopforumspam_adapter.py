"""
StopForumSpam – toxic IP ranges (CIDR). IPs believed to be used only for abuse.
No API key. https://www.stopforumspam.com/downloads/toxic_ip_cidr.txt
"""
import ipaddress
import logging
import re
from datetime import datetime, timezone
from typing import List

import requests

from .base import BaseCollector
from src.models import NormalizedRecord

logger = logging.getLogger(__name__)

SFS_TOXIC_CIDR_URL = "https://www.stopforumspam.com/downloads/toxic_ip_cidr.txt"
CIDR_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2})\s*$")


class StopForumSpamAdapter(BaseCollector):
    def __init__(self, **kwargs):
        self._session = requests.Session()
        self._session.headers["User-Agent"] = "ThreatCollector/1.0 (OSINT pipeline)"

    @property
    def source_name(self) -> str:
        return "stopforumspam"

    def fetch(self, limit: int | None = None, **kwargs) -> List[NormalizedRecord]:
        records: List[NormalizedRecord] = []
        now = datetime.now(timezone.utc).isoformat()
        try:
            r = self._session.get(SFS_TOXIC_CIDR_URL, timeout=60)
            r.raise_for_status()
            seen = set()
            for line in r.text.splitlines():
                line = line.strip()
                if not line:
                    continue
                m = CIDR_RE.match(line)
                if m:
                    cidr = m.group(1)
                    if cidr not in seen:
                        try:
                            ipaddress.ip_network(cidr, strict=False)
                            seen.add(cidr)
                            records.append(
                                NormalizedRecord(
                                    type="ipv4-addr",
                                    value=cidr,
                                    source=self.source_name,
                                    source_id=cidr[:64],
                                    first_seen=now,
                                    last_seen=now,
                                    tags=["stopforumspam", "toxic", "spam", "blocklist"],
                                    description="StopForumSpam toxic IP range",
                                    raw={},
                                )
                            )
                            if limit and len(records) >= limit:
                                break
                        except ValueError:
                            continue
        except requests.RequestException as e:
            logger.warning("StopForumSpam request failed: %s", e)
        except Exception as e:
            logger.exception("StopForumSpam fetch failed: %s", e)
        return records
