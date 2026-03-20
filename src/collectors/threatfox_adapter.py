"""
Abuse.ch ThreatFox collector.
Uses same ABUSE_CH_AUTH_KEY as URLhaus/MalwareBazaar.
API: POST https://threatfox-api.abuse.ch/api/v1/ with query get_iocs, days=1..7.
"""
import logging
from typing import List

import requests

from .base import BaseCollector
from src.models import NormalizedRecord

logger = logging.getLogger(__name__)

THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
# Map ThreatFox ioc_type to our normalized type
IOC_TYPE_MAP = {
    "domain": "domain-name",
    "url": "url",
    "ip": "ipv4-addr",
    "ip_port": "ipv4-addr",
    "md5": "file",
    "sha1": "file",
    "sha256": "file",
    "email": "email-addr",
}


class ThreatFoxAdapter(BaseCollector):
    def __init__(self, auth_key: str | None = None):
        self._auth_key = auth_key
        self._session = requests.Session()
        if auth_key:
            self._session.headers["Auth-Key"] = auth_key.strip()
        self._session.headers["Content-Type"] = "application/json"

    @property
    def source_name(self) -> str:
        return "threatfox"

    def fetch(self, limit: int | None = None, days: int = 3, **kwargs) -> List[NormalizedRecord]:
        records: List[NormalizedRecord] = []
        if not self._auth_key:
            logger.warning("ThreatFox requires ABUSE_CH_AUTH_KEY")
            return records
        try:
            payload = {"query": "get_iocs", "days": min(7, max(1, days))}
            r = self._session.post(THREATFOX_API, json=payload, timeout=60)
            r.raise_for_status()
            data = r.json()
            if data.get("query_status") != "ok":
                logger.warning("ThreatFox query_status: %s", data.get("query_status"))
                return records
            items = data.get("data", [])[: (limit or 5000)]
            for i in items:
                ioc_value = (i.get("ioc") or "").strip()
                if not ioc_value:
                    continue
                ioc_type = (i.get("ioc_type") or "").lower()
                norm_type = IOC_TYPE_MAP.get(ioc_type)
                if not norm_type:
                    if "hash" in ioc_type or ioc_type in ("md5", "sha1", "sha256"):
                        norm_type = "file"
                    else:
                        continue
                first_seen = i.get("first_seen") or ""
                last_seen = i.get("last_seen") or first_seen
                tags = list(i.get("tags") or [])
                malware = i.get("malware_printable") or i.get("malware")
                if malware:
                    tags.append(malware)
                records.append(
                    NormalizedRecord(
                        type=norm_type,
                        value=ioc_value,
                        source=self.source_name,
                        source_id=str(i.get("id", "")),
                        first_seen=first_seen,
                        last_seen=last_seen,
                        tags=tags,
                        description=i.get("threat_type_desc") or i.get("malware_printable"),
                        raw={
                            "threat_type": i.get("threat_type"),
                            "malware": i.get("malware"),
                            "confidence_level": i.get("confidence_level"),
                        },
                    )
                )
        except requests.RequestException as e:
            logger.warning("ThreatFox request failed: %s", e)
        except Exception as e:
            logger.exception("ThreatFox fetch failed: %s", e)
        return records
