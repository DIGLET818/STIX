"""
Orchestrates all enabled source adapters and returns aggregated normalized records.
"""
import logging
import os
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeoutError
from pathlib import Path
from typing import Any, List

import yaml
from dotenv import load_dotenv

from src.models import NormalizedRecord
from src.collectors import (
    SpamhausDropAdapter,
    DShieldAdapter,
    StopForumSpamAdapter,
    GreenSnowAdapter,
    EmergingThreatsAdapter,
    FireHOLAdapter,
    URLhausAdapter,
    MalwareBazaarAdapter,
    ThreatFoxAdapter,
    OpenPhishAdapter,
    PhishDestroyAdapter,
    BlocklistDeAdapter,
    SSLBLAdapter,
    AbuseIPDBAdapter,
    BinaryDefenseAdapter,
)

logger = logging.getLogger(__name__)

# Load .env from project root (parent of src)
_env_path = Path(__file__).resolve().parent.parent.parent / ".env"
load_dotenv(_env_path)

COLLECTOR_TIMEOUT_SECONDS = 400


def _load_config() -> dict:
    config_path = Path(__file__).resolve().parent.parent.parent / "config" / "config.yaml"
    if not config_path.exists():
        return {"sources": {"urlhaus": {"enabled": True}, "malwarebazaar": {"enabled": True}}}
    with open(config_path) as f:
        return yaml.safe_load(f) or {}


def run_collectors(
    config: dict | None = None,
    _out_list: List[NormalizedRecord] | None = None,
    progress_callback: None | Any = None,
) -> List[NormalizedRecord]:
    """
    Run all enabled collectors in parallel and return combined normalized records.
    If progress_callback is provided, it is called as (source_name, count) when each source completes.
    """
    load_dotenv(_env_path, override=True)  # ensure this thread sees keys from .env
    cfg = config or _load_config()
    sources_cfg = cfg.get("sources", {})
    all_records: List[NormalizedRecord] = _out_list if _out_list is not None else []
    enabled = [
        n for n in (
            "spamhausdrop", "dshield", "stopforumspam", "greensnow", "emergingthreats", "firehol",
            "urlhaus", "malwarebazaar", "threatfox", "openphish", "phishdestroy", "blocklistde", "sslbl", "abuseipdb", "binarydefense"
        )
        if sources_cfg.get(n, {}).get("enabled", True)
    ]
    logger.info("Collector run starting: sources=%s", enabled)

    def run_spamhausdrop() -> List[NormalizedRecord]:
        try:
            adapter = SpamhausDropAdapter()
            limit = sources_cfg.get("spamhausdrop", {}).get("limit", 2000)
            recs = adapter.fetch(limit=limit)
            logger.info("Spamhaus DROP collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("Spamhaus DROP collector failed: %s", e)
            return []

    def run_dshield() -> List[NormalizedRecord]:
        try:
            adapter = DShieldAdapter()
            limit = sources_cfg.get("dshield", {}).get("limit", 500)
            recs = adapter.fetch(limit=limit)
            logger.info("DShield collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("DShield collector failed: %s", e)
            return []

    def run_stopforumspam() -> List[NormalizedRecord]:
        try:
            adapter = StopForumSpamAdapter()
            limit = sources_cfg.get("stopforumspam", {}).get("limit", 2000)
            recs = adapter.fetch(limit=limit)
            logger.info("StopForumSpam collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("StopForumSpam collector failed: %s", e)
            return []

    def run_greensnow() -> List[NormalizedRecord]:
        try:
            adapter = GreenSnowAdapter()
            limit = sources_cfg.get("greensnow", {}).get("limit", 2000)
            recs = adapter.fetch(limit=limit)
            logger.info("GreenSnow collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("GreenSnow collector failed: %s", e)
            return []

    def run_emergingthreats() -> List[NormalizedRecord]:
        try:
            adapter = EmergingThreatsAdapter()
            limit = sources_cfg.get("emergingthreats", {}).get("limit", 2000)
            recs = adapter.fetch(limit=limit)
            logger.info("Emerging Threats collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("Emerging Threats collector failed: %s", e)
            return []

    def run_firehol() -> List[NormalizedRecord]:
        try:
            adapter = FireHOLAdapter()
            limit = sources_cfg.get("firehol", {}).get("limit", 2000)
            recs = adapter.fetch(limit=limit)
            logger.info("FireHOL collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("FireHOL collector failed: %s", e)
            return []

    def run_urlhaus() -> List[NormalizedRecord]:
        try:
            auth = os.getenv("ABUSE_CH_AUTH_KEY", "").strip() or None
            adapter = URLhausAdapter(auth_key=auth)
            limit = sources_cfg.get("urlhaus", {}).get("limit", 1000)
            recs = adapter.fetch(limit=limit)
            logger.info("URLhaus collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("URLhaus collector failed: %s", e)
            return []

    def run_malwarebazaar() -> List[NormalizedRecord]:
        try:
            auth = os.getenv("ABUSE_CH_AUTH_KEY", "").strip() or None
            adapter = MalwareBazaarAdapter(auth_key=auth)
            limit = sources_cfg.get("malwarebazaar", {}).get("limit", 500)
            recs = adapter.fetch(limit=limit)
            logger.info("MalwareBazaar collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("MalwareBazaar collector failed: %s", e)
            return []

    def run_threatfox() -> List[NormalizedRecord]:
        try:
            auth = os.getenv("ABUSE_CH_AUTH_KEY", "").strip() or None
            adapter = ThreatFoxAdapter(auth_key=auth)
            days = sources_cfg.get("threatfox", {}).get("days", 3)
            limit = sources_cfg.get("threatfox", {}).get("limit")
            recs = adapter.fetch(limit=limit, days=days)
            logger.info("ThreatFox collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("ThreatFox collector failed: %s", e)
            return []

    def run_openphish() -> List[NormalizedRecord]:
        try:
            adapter = OpenPhishAdapter()
            limit = sources_cfg.get("openphish", {}).get("limit", 2000)
            recs = adapter.fetch(limit=limit)
            logger.info("OpenPhish collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("OpenPhish collector failed: %s", e)
            return []

    def run_phishdestroy() -> List[NormalizedRecord]:
        try:
            adapter = PhishDestroyAdapter()
            limit = sources_cfg.get("phishdestroy", {}).get("limit", 5000)
            list_name = sources_cfg.get("phishdestroy", {}).get("list", "primary")
            recs = adapter.fetch(limit=limit, list_name=list_name)
            logger.info("PhishDestroy collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("PhishDestroy collector failed: %s", e)
            return []

    def run_blocklistde() -> List[NormalizedRecord]:
        try:
            adapter = BlocklistDeAdapter()
            limit = sources_cfg.get("blocklistde", {}).get("limit", 2000)
            time_seconds = sources_cfg.get("blocklistde", {}).get("time_seconds", 3600)
            recs = adapter.fetch(limit=limit, time_seconds=time_seconds)
            logger.info("Blocklist.de collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("Blocklist.de collector failed: %s", e)
            return []

    def run_sslbl() -> List[NormalizedRecord]:
        try:
            adapter = SSLBLAdapter()
            limit = sources_cfg.get("sslbl", {}).get("limit", 2000)
            recs = adapter.fetch(limit=limit)
            logger.info("SSLBL collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("SSLBL collector failed: %s", e)
            return []

    def run_abuseipdb() -> List[NormalizedRecord]:
        try:
            api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip() or None
            adapter = AbuseIPDBAdapter(api_key=api_key)
            limit = sources_cfg.get("abuseipdb", {}).get("limit", 5000)
            confidence_minimum = sources_cfg.get("abuseipdb", {}).get("confidence_minimum", 90)
            recs = adapter.fetch(limit=limit, confidence_minimum=confidence_minimum)
            logger.info("AbuseIPDB collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("AbuseIPDB collector failed: %s", e)
            return []

    def run_binarydefense() -> List[NormalizedRecord]:
        try:
            adapter = BinaryDefenseAdapter()
            limit = sources_cfg.get("binarydefense", {}).get("limit", 5000)
            recs = adapter.fetch(limit=limit)
            logger.info("Binary Defense collected %d records", len(recs))
            return recs
        except Exception as e:
            logger.warning("Binary Defense collector failed: %s", e)
            return []

    future_to_name: dict = {}
    with ThreadPoolExecutor(max_workers=8) as executor:
        if sources_cfg.get("spamhausdrop", {}).get("enabled", True):
            logger.info("Fetching Spamhaus DROP...")
            f = executor.submit(run_spamhausdrop)
            future_to_name[f] = "spamhausdrop"
        if sources_cfg.get("dshield", {}).get("enabled", True):
            logger.info("Fetching DShield...")
            f = executor.submit(run_dshield)
            future_to_name[f] = "dshield"
        if sources_cfg.get("stopforumspam", {}).get("enabled", True):
            logger.info("Fetching StopForumSpam...")
            f = executor.submit(run_stopforumspam)
            future_to_name[f] = "stopforumspam"
        if sources_cfg.get("greensnow", {}).get("enabled", True):
            logger.info("Fetching GreenSnow...")
            f = executor.submit(run_greensnow)
            future_to_name[f] = "greensnow"
        if sources_cfg.get("emergingthreats", {}).get("enabled", True):
            logger.info("Fetching Emerging Threats...")
            f = executor.submit(run_emergingthreats)
            future_to_name[f] = "emergingthreats"
        if sources_cfg.get("firehol", {}).get("enabled", True):
            logger.info("Fetching FireHOL...")
            f = executor.submit(run_firehol)
            future_to_name[f] = "firehol"
        if sources_cfg.get("urlhaus", {}).get("enabled", True):
            logger.info("Fetching URLhaus...")
            f = executor.submit(run_urlhaus)
            future_to_name[f] = "urlhaus"
        if sources_cfg.get("malwarebazaar", {}).get("enabled", True):
            logger.info("Fetching MalwareBazaar...")
            f = executor.submit(run_malwarebazaar)
            future_to_name[f] = "malwarebazaar"
        if sources_cfg.get("threatfox", {}).get("enabled", True):
            logger.info("Fetching ThreatFox...")
            f = executor.submit(run_threatfox)
            future_to_name[f] = "threatfox"
        if sources_cfg.get("openphish", {}).get("enabled", True):
            logger.info("Fetching OpenPhish...")
            f = executor.submit(run_openphish)
            future_to_name[f] = "openphish"
        if sources_cfg.get("phishdestroy", {}).get("enabled", True):
            logger.info("Fetching PhishDestroy...")
            f = executor.submit(run_phishdestroy)
            future_to_name[f] = "phishdestroy"
        if sources_cfg.get("blocklistde", {}).get("enabled", True):
            logger.info("Fetching Blocklist.de...")
            f = executor.submit(run_blocklistde)
            future_to_name[f] = "blocklistde"
        if sources_cfg.get("sslbl", {}).get("enabled", True):
            logger.info("Fetching SSLBL...")
            f = executor.submit(run_sslbl)
            future_to_name[f] = "sslbl"
        if sources_cfg.get("abuseipdb", {}).get("enabled", True):
            logger.info("Fetching AbuseIPDB...")
            f = executor.submit(run_abuseipdb)
            future_to_name[f] = "abuseipdb"
        if sources_cfg.get("binarydefense", {}).get("enabled", True):
            logger.info("Fetching Binary Defense...")
            f = executor.submit(run_binarydefense)
            future_to_name[f] = "binarydefense"

        futures = list(future_to_name.keys())
        if not futures:
            logger.info("Total raw records: 0 (no sources enabled)")
            return all_records

        for f in as_completed(futures, timeout=COLLECTOR_TIMEOUT_SECONDS):
            name = future_to_name.get(f, "?")
            try:
                recs = f.result()
                all_records.extend(recs)
                if callable(progress_callback):
                    progress_callback(name, len(recs))
            except Exception as e:
                logger.warning("Collector task exception (%s): %s", name, e)
                if callable(progress_callback):
                    progress_callback(name, 0)

    logger.info("Total raw records: %d", len(all_records))
    return all_records
