"""
Build STIX 2.1 objects (Identity, Indicators, Observed-Data) from deduplicated records.
"""
import logging
from datetime import datetime, timezone, timedelta
from typing import List

import stix2
from stix2 import MemoryStore

from src.models import DeduplicatedRecord

logger = logging.getLogger(__name__)


def _escape_pattern_string(s: str) -> str:
    """Escape single backslash and single quote for STIX pattern."""
    return s.replace("\\", "\\\\").replace("'", "\\'")


def _pattern_for(rec: DeduplicatedRecord) -> str:
    """Generate STIX pattern for the observable."""
    v = _escape_pattern_string(rec.value)
    if rec.type == "ipv4-addr":
        return f"[ipv4-addr:value = '{v}']"
    if rec.type == "ipv6-addr":
        return f"[ipv6-addr:value = '{v}']"
    if rec.type == "domain-name":
        return f"[domain-name:value = '{v}']"
    if rec.type == "url":
        return f"[url:value = '{v}']"
    if rec.type == "email-addr":
        return f"[email-addr:value = '{v}']"
    if rec.type == "file":
        return f"[file:hashes.'SHA-256' = '{v}']"
    return f"[x-custom:value = '{v}']"


def _observed_data_for(rec: DeduplicatedRecord, identity_id: str):
    """Build Observed-Data SDO containing the cyber observable."""
    first = rec.first_seen[:19].replace(" ", "T") if rec.first_seen else None
    last = rec.last_seen[:19].replace(" ", "T") if rec.last_seen else None
    if rec.type == "ipv4-addr":
        obj = stix2.IPv4Address(value=rec.value)
    elif rec.type == "ipv6-addr":
        obj = stix2.IPv6Address(value=rec.value)
    elif rec.type == "domain-name":
        obj = stix2.DomainName(value=rec.value)
    elif rec.type == "url":
        obj = stix2.URL(value=rec.value)
    elif rec.type == "email-addr":
        obj = stix2.EmailAddress(value=rec.value)
    elif rec.type == "file":
        obj = stix2.File(hashes={"SHA-256": rec.value})
    else:
        return None
    return stix2.ObservedData(
        first_observed=first,
        last_observed=last,
        number_observed=rec.merged_count,
        objects={"0": obj},
        created_by_ref=identity_id,
    )


def build_stix_bundle(
    records: List[DeduplicatedRecord],
    identity_name: str = "Threat Intel Pipeline",
    identity_description: str = "Aggregated OSINT",
    valid_until_days: int | None = 90,
) -> list:
    """
    Create STIX 2.1 Identity, Indicators, Observed-Data and Relationships.
    Returns a list of STIX objects (for bundle or MemoryStore).
    """
    identity = stix2.Identity(
        name=identity_name,
        description=identity_description,
        identity_class="organization",
    )
    identity_id = identity.id
    objs: list = [identity]

    for rec in records:
        pattern = _pattern_for(rec)
        valid_from = rec.first_seen[:19].replace(" ", "T") if rec.first_seen else None
        valid_until = None
        if valid_until_days and rec.last_seen:
            try:
                last = datetime.fromisoformat(rec.last_seen.replace("Z", "+00:00"))
                valid_until = (last + timedelta(days=valid_until_days)).isoformat()
            except Exception:
                pass
        labels = list(rec.tags)[:10]
        labels.append(f"confidence:{int(rec.confidence)}")
        ext_refs = []
        for ref in (rec.raw_refs or [])[:5]:
            ext_refs.append(
                stix2.ExternalReference(
                    source_name=ref.get("source", ""),
                    description=ref.get("source_id", ""),
                )
            )
        ind = stix2.Indicator(
            pattern=pattern,
            pattern_type="stix",
            valid_from=valid_from,
            valid_until=valid_until,
            labels=labels,
            confidence=int(min(100, rec.confidence)),
            created_by_ref=identity_id,
            external_references=ext_refs if ext_refs else None,
        )
        objs.append(ind)
        od = _observed_data_for(rec, identity_id)
        if od:
            objs.append(od)
            objs.append(
                stix2.Relationship(
                    ind, "based-on", od, created_by_ref=identity_id
                )
            )
    logger.info("STIX engine produced %d objects", len(objs))
    return objs


def build_memory_store(records: List[DeduplicatedRecord], config: dict | None = None) -> MemoryStore:
    """Build a stix2 MemoryStore with all objects. Used to feed TAXII or export bundle."""
    cfg = config or {}
    stix_cfg = cfg.get("stix", {})
    objs = build_stix_bundle(
        records,
        identity_name=stix_cfg.get("identity_name", "Threat Intel Pipeline"),
        identity_description=stix_cfg.get("identity_description", ""),
        valid_until_days=stix_cfg.get("indicator_valid_until_days"),
    )
    store = MemoryStore(objs)
    return store
