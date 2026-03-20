"""
Abuse.ch SSL Blacklist – malicious SSL certificate SHA1 fingerprints (C&C, etc.).
No API key. Feed: https://sslbl.abuse.ch/blacklist/sslblacklist.csv
"""
import csv
import io
import logging
import re
from datetime import datetime, timezone
from typing import List

import requests

from .base import BaseCollector
from src.models import NormalizedRecord

logger = logging.getLogger(__name__)

SSLBL_CSV_URL = "https://sslbl.abuse.ch/blacklist/sslblacklist.csv"
SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")


class SSLBLAdapter(BaseCollector):
    def __init__(self, **kwargs):
        self._session = requests.Session()
        self._session.headers["User-Agent"] = "ThreatCollector/1.0 (OSINT pipeline)"

    @property
    def source_name(self) -> str:
        return "sslbl"

    def fetch(self, limit: int | None = None, **kwargs) -> List[NormalizedRecord]:
        records: List[NormalizedRecord] = []
        now = datetime.now(timezone.utc).isoformat()
        try:
            r = self._session.get(SSLBL_CSV_URL, timeout=60)
            r.raise_for_status()
            # Skip comment lines, then parse CSV: Listingdate,SHA1,Listingreason
            lines = [ln for ln in r.text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            reader = csv.DictReader(io.StringIO("\n".join(lines)), fieldnames=["Listingdate", "SHA1", "Listingreason"])
            seen = set()
            for row in reader:
                sha1 = (row.get("SHA1") or "").strip().lower()
                if not SHA1_RE.match(sha1) or sha1 in seen:
                    continue
                seen.add(sha1)
                reason = (row.get("Listingreason") or "").strip() or "Malware C&C"
                # File observable: value as hash (STIX file hashes are in hashes dict; we use value for the primary identifier)
                records.append(
                    NormalizedRecord(
                        type="file",
                        value=f"SHA1:{sha1}",
                        source=self.source_name,
                        source_id=sha1[:64],
                        first_seen=now,
                        last_seen=now,
                        tags=["sslbl", "malware", "c2", "certificate"],
                        description=f"SSLBL malicious cert: {reason}",
                        raw={"listingreason": reason},
                    )
                )
                if limit and len(records) >= limit:
                    break
        except requests.RequestException as e:
            logger.warning("SSLBL request failed: %s", e)
        except Exception as e:
            logger.exception("SSLBL fetch failed: %s", e)
        return records
