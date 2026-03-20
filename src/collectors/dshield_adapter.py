"""
DShield (SANS Internet Storm Center) – top attacking IPs and /24 block list.
No API key. Use custom User-Agent; don't fetch more than once per hour.
Feeds: https://feeds.dshield.org/feeds/topips.txt, https://feeds.dshield.org/block.txt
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

DSHIELD_TOPIPS_URL = "https://feeds.dshield.org/feeds/topips.txt"
DSHIELD_BLOCK_URL = "https://feeds.dshield.org/block.txt"
IP_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s")


class DShieldAdapter(BaseCollector):
    def __init__(self, **kwargs):
        self._session = requests.Session()
        self._session.headers["User-Agent"] = "ThreatCollector/1.0 (OSINT pipeline; contact: security@example.com)"

    @property
    def source_name(self) -> str:
        return "dshield"

    def fetch(self, limit: int | None = None, **kwargs) -> List[NormalizedRecord]:
        records: List[NormalizedRecord] = []
        now = datetime.now(timezone.utc).isoformat()
        seen = set()
        try:
            # Top IPs: "IP hostname" or "IP TIMEOUT" per line
            r = self._session.get(DSHIELD_TOPIPS_URL, timeout=30)
            r.raise_for_status()
            for line in r.text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = IP_RE.match(line)
                if m:
                    ip_str = m.group(1)
                    if ip_str not in seen:
                        try:
                            ipaddress.ip_address(ip_str)
                            seen.add(ip_str)
                            records.append(
                                NormalizedRecord(
                                    type="ipv4-addr",
                                    value=ip_str,
                                    source=self.source_name,
                                    source_id=ip_str[:64],
                                    first_seen=now,
                                    last_seen=now,
                                    tags=["dshield", "attacker", "blocklist"],
                                    description="DShield top attacking IP",
                                    raw={},
                                )
                            )
                            if limit and len(records) >= limit:
                                return records
                        except ValueError:
                            continue
        except requests.RequestException as e:
            logger.warning("DShield topips request failed: %s", e)
        # Block list: tab-delimited, col1=start IP, col3=24 → CIDR
        try:
            r = self._session.get(DSHIELD_BLOCK_URL, timeout=30)
            r.raise_for_status()
            for line in r.text.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("start"):
                    continue
                parts = line.split("\t")
                if len(parts) >= 3:
                    start_ip = parts[0].strip()
                    try:
                        prefix = int(parts[2].strip())
                    except (ValueError, IndexError):
                        prefix = 24
                    cidr = f"{start_ip}/{prefix}"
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
                                    tags=["dshield", "block", "attacker", "blocklist"],
                                    description="DShield top attacking /24",
                                    raw={},
                                )
                            )
                            if limit and len(records) >= limit:
                                return records
                        except ValueError:
                            continue
        except requests.RequestException as e:
            logger.warning("DShield block request failed: %s", e)
        return records
