# Threat Intelligence Pipeline — Implementation Approach

This document describes how to implement the pipeline from OSINT sources through to a TAXII feed for SOC/SIEM consumption.

---

## 1. Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────┐
│  OSINT SOURCES                                                              │
│  • Abuse.ch (URLhaus, MalwareBazaar, ThreatFox)                             │
│  • Spamhaus DROP, DShield, StopForumSpam, GreenSnow, ET, FireHOL, OpenPhish, etc. │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  THREAT COLLECTOR                                                            │
│  • Scheduled/on-demand fetch                                                 │
│  • Normalized raw records (type, value, source, metadata)                    │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  DEDUPLICATION + CONFIDENCE SCORE                                            │
│  • Canonical key per observable (e.g. hash, ip, domain)                      │
│  • Merge sources; compute confidence from source count & reputation           │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  STIX 2.1 ENGINE                                                             │
│  • Indicator, Observed-Data, Identity, SROs                                 │
│  • Single MemoryStore / backend for TAXII                                    │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  TAXII 2.1 FEED SERVER                                                       │
│  • Medallion + Memory or MongoDB backend                                     │
│  • Collections per feed or single unified collection                         │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  SOC / SIEM CLIENTS                                                          │
│  • TAXII 2.1 client (e.g. stix2 TAXIICollectionSource, OpenCTI, Splunk)     │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Component-by-Component Implementation

### 2.1 OSINT Sources

| Source        | Data types              | API / access                    | Notes |
|---------------|-------------------------|----------------------------------|-------|
| **Abuse.ch URLhaus** | URLs, hosts, hashes     | REST (recent, download, query)   | Auth key for higher limits |
| **Abuse.ch MalwareBazaar** | File hashes, tags, samples | REST (query, download)      | Auth key for bulk |
| **Abuse.ch ThreatFox** | IOCs (IP, domain, URL, hash) | REST (get_iocs)             | Same auth key as URLhaus |
| **OpenPhish, PhishDestroy, Blocklist.de, SSLBL, Binary Defense** | URLs, domains, IPs, hashes | Public feeds / APIs | No key or optional key |

**Implementation:**

- **URLhaus**: `GET https://urlhaus-api.abuse.ch/v1/urls/recent/` (and similar). Parse JSON; extract URL, host, status, tags, file hashes. Map to internal record.
- **MalwareBazaar**: `POST https://api.abuse.ch/api/v1/` with `query=get_recent` (or tag/hash). Map hashes, file types, tags to internal record.

All collector modules should:
- Return a **list of normalized raw records** (see 2.2).
- Handle rate limits, timeouts, and log errors without failing the whole run.

---

### 2.2 Threat Collector

**Role:** Fetch from each source and output a single stream of **normalized raw records**.

**Normalized record schema (internal):**

```python
{
    "type": "ipv4-addr" | "domain-name" | "url" | "file" | "email-addr",
    "value": str,           # canonical value (e.g. "192.0.2.1", "evil.com")
    "source": str,          # "urlhaus" | "malwarebazaar" | "threatfox" | ...
    "source_id": str,       # external ID (pulse ID, URLhaus ID, etc.)
    "first_seen": str,      # ISO8601
    "last_seen": str,
    "tags": list[str],
    "description": str | None,
    "raw": dict             # optional source-specific fields
}
```

**Implementation:**

- One **adapter per source** (e.g. `collectors/urlhaus_adapter.py`, `collectors/malwarebazaar_adapter.py`, `collectors/threatfox_adapter.py`).
- A **collector orchestrator** that:
  - Loads config (API keys, endpoints, which sources are enabled).
  - Calls each adapter; aggregates lists of normalized records.
  - Optionally writes to a queue or file for the next stage.
- Run mode: **scheduled** (cron/systemd timer) or **on-demand** (CLI/API). Recommend configurable interval (e.g. every 15–60 minutes for “recent” feeds).

---

### 2.3 Deduplication + Confidence Score

**Role:** One canonical entry per observable; attach a confidence score for downstream use.

**Deduplication key:**

- **ipv4-addr / ipv6-addr:** `value` (normalized).
- **domain-name:** lowercased `value`.
- **url:** full URL or normalized (scheme + host + path; optional normalization).
- **file:** use SHA-256 as primary key (if available); else SHA-1, MD5.

**Logic:**

1. Group all normalized records by `(type, canonical_key)`.
2. **Merge:** keep one “best” record per group:
   - `first_seen` = min of all `first_seen`
   - `last_seen` = max of all `last_seen`
   - `sources` = list of unique `source` values
   - `tags` = union of all tags
   - `descriptions` = merge or concatenate (avoid huge text; cap length)
3. **Confidence score** (0–100 or 0.0–1.0):
   - Base: number of distinct sources (e.g. +25 per source, capped).
   - Optional: source weight (e.g. URLhaus = 1.0, MalwareBazaar = 0.8).
   - Optional: recency (higher if `last_seen` is recent).
   - Optional: tag-based boost (e.g. “malware”, “phishing”).
   - Formula example: `confidence = min(100, 20 * num_sources + recency_bonus + tag_bonus)`.

**Output:** Same schema as normalized record, plus:

- `sources: list[str]`
- `confidence: float`
- `merged_count: int` (number of raw records merged).

This output is the **single source of truth** for the STIX layer.

---

### 2.4 STIX 2.1 Engine

**Role:** Turn deduplicated records into STIX 2.1 objects and keep them in a store that the TAXII server can serve.

**Objects to create:**

1. **Identity** (once per pipeline or per source):
   - Name, e.g. “Threat Intel Pipeline” .
   - Used as `created_by_ref` on indicators.

2. **Indicators:**
   - `pattern` = STIX pattern from type + value (e.g. `[ipv4-addr:value = '192.0.2.1']`).
   - `valid_from` = `first_seen`.
   - `valid_until` = optional (e.g. `last_seen + 90 days` or leave unset).
   - `labels` = tags + “confidence:X”.
   - `confidence` = use the integer 0–100 from the previous stage (STIX 2.1 uses 0–100).
   - `created_by_ref` = Identity id.
   - `external_references` = optional (link to URLhaus, Abuse.ch, etc.).

3. **Observed-Data** (optional but useful for SOC):
   - One per indicator, containing the cyber observable (e.g. `ipv4-addr`, `url`, `file`).
   - Links to real-world sighting time windows.

4. **Relationships (SROs):**
   - Indicator –`based-on`–> Observed-Data.
   - Optionally Indicator –`indicates`–> Vulnerability or Malware (if you model those).

**Libraries:**

- **stix2** (OASIS): `pip install stix2`. Use `stix2.Indicator`, `stix2.Identity`, `stix2.ObservedData`, `stix2.Relationship`, and `stix2.MemoryStore` (or a custom backend).

**Pattern mapping (examples):**

- IPv4: `[ipv4-addr:value = 'x.x.x.x']`
- Domain: `[domain-name:value = 'example.com']`
- URL: `[url:value = 'https://...']`
- File (SHA-256): `[file:hashes.'SHA-256' = '...']`

**Persistence:**

- **Option A:** In-memory `MemoryStore`; at startup, run collector → dedup → STIX engine and fill the store; TAXII server reads from this (good for PoC).
- **Option B:** Persist STIX JSON to disk; on startup load into MemoryStore (or custom backend).
- **Option C:** Use medallion’s **MongoDB backend** and push STIX objects via medallion’s API or by writing to the same DB schema medallion expects (best for production-like setup).

---

### 2.5 TAXII 2.1 Feed Server

**Role:** Expose the STIX 2.1 objects via TAXII 2.1 so SOC/SIEM can poll or sync.

**Options:**

1. **Medallion** (OASIS, `pip install medallion`):
   - TAXII 2.0/2.1 server; supports Memory and MongoDB backends.
   - You run: `medallion --port 5000 config.json`.
   - Config: backend (memory/mongodb), auth, API roots, collections.
   - **Integration:** Either (a) pre-populate backend (e.g. load JSON into memory backend at startup), or (b) run a separate process that pushes STIX bundles to medallion’s add endpoint if it exposes one, or (c) use MongoDB backend and have your STIX engine write STIX objects into the same MongoDB that medallion uses (see medallion’s MongoDB schema docs).

2. **Custom Flask/FastAPI app** that implements TAXII 2.1 Discovery and Collection API and reads from your STIX store (MemoryStore or DB). More work but full control.

**Recommendation for this project:** Use **medallion** with **Memory backend** for development: at startup, run pipeline (collect → dedup → STIX), then load the resulting STIX bundle(s) into medallion’s memory store and start medallion. For production, switch to MongoDB backend and have the STIX engine write to MongoDB (or to a file that medallion’s memory backend loads).

**TAXII endpoints (typical):**

- Discovery: `GET /taxii2/` (or similar).
- API root: `GET /taxii2/<api_root>/`.
- Collections: `GET /taxii2/<api_root>/collections/`.
- Objects: `GET /taxii2/<api_root>/collections/<id>/objects/`.

Clients use `Accept: application/taxii+json;version=2.1` and `Accept: application/stix+json;version=2.1`.

---

### 2.6 SOC / SIEM Clients

**Role:** Consume the TAXII feed.

- **stix2 TAXII client:** `TAXIICollectionSource(uri, auth, ...)` then `.query()` or iterate to get STIX objects.
- **OpenCTI, Splunk, QRadar, etc.:** Configure a TAXII 2.1 feed with your server’s URL, API root, collection ID, and credentials if you enable auth.

No code changes in the pipeline; ensure the TAXII server is reachable and returns valid STIX 2.1.

---

## 3. Technology Stack Summary

| Layer           | Technology |
|----------------|------------|
| Language       | Python 3.10+ |
| OSINT – Abuse.ch, OpenPhish, etc. | requests + REST APIs / feeds |
| Deduplication  | Custom (dict/keyed by observable) |
| STIX           | stix2      |
| TAXII server   | medallion  |
| Config         | .env + YAML/JSON |
| Scheduling     | cron or APScheduler |

---

## 4. Project Layout (Suggested)

```
STIX/
├── config/
│   ├── config.yaml          # sources, intervals, TAXII settings
│   └── .env.example
├── src/
│   ├── __init__.py
│   ├── collectors/
│   │   ├── __init__.py
│   │   ├── base.py          # abstract adapter interface
│   │   ├── urlhaus_adapter.py
│   │   ├── malwarebazaar_adapter.py
│   │   ├── threatfox_adapter.py
│   │   └── ... (openphish, phishdestroy, blocklistde, sslbl, etc.)
│   ├── pipeline/
│   │   ├── __init__.py
│   │   ├── collector.py     # orchestrates all collectors
│   │   ├── deduplication.py # dedup + confidence
│   │   └── stix_engine.py   # normalized → STIX 2.1
│   ├── server/
│   │   ├── __init__.py
│   │   ├── taxii_config.json
│   │   └── run_taxii.py     # load STIX into medallion + start server
│   └── cli.py               # run pipeline, run server
├── tests/
├── requirements.txt
├── .env.example
└── IMPLEMENTATION.md        # this file
```

---

## 5. Implementation Order

1. **Config and env:** API keys, base URLs, which sources are on.
2. **Normalized record schema:** Define in code (dataclass or Pydantic).
3. **One collector:** Start with URLhaus (or MalwareBazaar); implement adapter and unit tests.
4. **Second collector:** Add URLhaus or MalwareBazaar; integrate into orchestrator.
5. **Deduplication + confidence:** Keying, merge logic, confidence formula; unit tests.
6. **STIX engine:** Map one type (e.g. IPv4) end-to-end; then domain, URL, file.
7. **TAXII:** Medallion config; load one bundle from STIX engine; verify with stix2 TAXII client.
8. **Scheduling and hardening:** Logging, retries, rate limits, optional persistence (file or MongoDB).

---

## 6. Security and Operations

- **Secrets:** Keep API keys in `.env`; never commit. Use `python-dotenv` in app.
- **Network:** Run TAXII server behind HTTPS and firewall; restrict to SOC/SIEM IPs if possible.
- **Auth:** Enable medallion auth (e.g. HTTP Basic) for TAXII.
- **Rate limits:** Respect Abuse.ch and other API limits; add backoff and optional caching of “recent” responses.
- **Logging:** Log collector runs, record counts, dedup stats, and TAXII requests (without logging full IOCs if sensitive).

This gives you a complete, step-by-step approach to implement the pipeline from OSINT to TAXII for SOC/SIEM clients.
