# Threat Intelligence Pipeline (STIX 2.1 / TAXII 2.1)

Pipeline: **OSINT sources → Threat Collector → Deduplication + Confidence → STIX 2.1 Engine → TAXII Feed Server → SOC/SIEM**.

See **[IMPLEMENTATION.md](IMPLEMENTATION.md)** for the detailed design and implementation approach.

## Quick start

1. **Install**
   ```bash
   cd /path/to/STIX
   pip install -r requirements.txt
   ```

2. **Configure**
   - Copy `config/.env.example` to `.env` in the project root.
   - Set **ABUSE_CH_AUTH_KEY** (see `.env.example`) for URLhaus, MalwareBazaar, and ThreatFox. AbuseIPDB key is optional.
   - Run `PYTHONPATH=. python scripts/check_sources.py` to verify sources, or use the UI **Check setup** button.

3. **Run pipeline and export STIX bundle**
   ```bash
   export PYTHONPATH=.   # or run from project root
   python -m src.cli collect --export data/stix_bundle.json
   ```

4. **Serve TAXII** (uses the bundle exported above)
   ```bash
   python -m src.cli serve --data data/stix_bundle.json --port 5000
   ```
   Or in one shot: `python -m src.cli run --export data/stix_bundle.json --serve --port 5000`

5. **Consume from SOC/SIEM**
   - TAXII Discovery: `http://localhost:5000/taxii2/`
   - Use a TAXII 2.1 client (e.g. stix2 `TAXIICollectionSource`) or configure OpenCTI/Splunk/QRadar with this URL and collection ID.

## Project layout

```
config/           # config.yaml, .env.example, taxii_config.json
src/
  collectors/     # URLhaus, MalwareBazaar, ThreatFox, OpenPhish, PhishDestroy, etc.
  pipeline/       # collector orchestration, deduplication, STIX engine
  server/         # TAXII run script
  models.py       # NormalizedRecord, DeduplicatedRecord
  cli.py          # collect | serve | run
data/             # stix_bundle.json (generated)
```

## Threat Collector UI

To see the Threat Collector working in a browser:

```bash
cd /path/to/STIX
export PYTHONPATH=.
pip install -r requirements.txt   # includes Flask
python -m src.server.collector_ui
```

Then open **http://127.0.0.1:5050**. Click **Run collector** to fetch from 15 sources: Spamhaus DROP, DShield, StopForumSpam, GreenSnow, Emerging Threats, FireHOL, URLhaus, MalwareBazaar, ThreatFox, OpenPhish, PhishDestroy, Blocklist.de, SSLBL, AbuseIPDB, and Binary Defense; the table shows type, value, source, first seen, and tags. Use the filter dropdowns to narrow by source or observable type. Optional: `--port 5051` or `--host 0.0.0.0` to allow LAN access.

**If the collector doesn't run or shows 0 records:** Use the project's virtualenv and install dependencies there: `python -m venv venv`, `source venv/bin/activate` (or `venv\Scripts\activate` on Windows), then `pip install -r requirements.txt`. Start the UI with the same venv active: `PYTHONPATH=. python -m src.server.collector_ui`. Ensure **ABUSE_CH_AUTH_KEY** is set in `.env` for URLhaus/MalwareBazaar/ThreatFox.

## Commands

| Command | Description |
|--------|-------------|
| `python -m src.cli collect [--export PATH]` | Run collectors → dedup → STIX; optionally write bundle to PATH. |
| `python -m src.cli serve [--data PATH] [--port 5000]` | Start TAXII server using bundle at PATH. |
| `python -m src.cli run [--export PATH] [--serve] [--port 5000]` | Run pipeline, then optionally start TAXII. |
| `python -m src.server.collector_ui [--port 5050]` | Start web UI to run and view Threat Collector results. |

## Notes

- **Medallion** memory backend may expect its own JSON layout; if the server doesn’t show your data, check [medallion docs](https://medallion.readthedocs.io/) for the expected format and adapt the export or use the MongoDB backend.
- For production: use HTTPS, restrict access, and consider persisting to MongoDB and using medallion’s MongoDB backend.
