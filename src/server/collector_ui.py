"""
Simple web UI to run the Threat Collector and view normalized records in the browser.
Run from project root:  PYTHONPATH=. python -m src.server.collector_ui
Then open http://127.0.0.1:5050
"""
import json
import logging
import sys
from pathlib import Path

# Configure logging first so collector/pipeline logs appear in the terminal
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
    force=True,
)
for _name in ("src.collectors", "src.pipeline", "src.pipeline.collector"):
    logging.getLogger(_name).setLevel(logging.INFO)

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv
load_dotenv(ROOT / ".env")

from flask import Flask, render_template_string, request, jsonify

# In-memory cache of last run (single process only)
_last_records: list[dict] = []
_last_run_info: dict = {}

# Progress during run: per-source counts
_run_progress: dict = {}

# All integrated sources (used for progress, filter, diagnose, and "Sources integrated" count)
SOURCES_INTEGRATED = 15
SOURCE_NAMES_ACTIVE = [
    "spamhausdrop", "dshield", "stopforumspam", "greensnow", "emergingthreats", "firehol",
    "urlhaus", "malwarebazaar", "threatfox", "openphish", "phishdestroy",
    "blocklistde", "sslbl", "abuseipdb", "binarydefense",
]

app = Flask(__name__)
log = logging.getLogger("collector_ui")


def _record_to_dict(r) -> dict:
    desc = r.description
    if desc is None:
        desc = ""
    if not isinstance(desc, str):
        desc = str(desc)
    desc = desc[:200]
    return {
        "type": r.type,
        "value": r.value,
        "source": r.source,
        "source_id": r.source_id,
        "first_seen": r.first_seen,
        "last_seen": r.last_seen,
        "tags": r.tags or [],
        "description": desc,
    }


@app.route("/")
def index():
    return render_template_string(INDEX_HTML)


def _no_data_hint():
    import os
    has_abuse = bool(os.getenv("ABUSE_CH_AUTH_KEY", "").strip())
    if not has_abuse:
        return "Set ABUSE_CH_AUTH_KEY in .env (get key at https://auth.abuse.ch/)"
    return "Check config/config.yaml (sources enabled) and server logs for API errors."


RUN_TIMEOUT_SECONDS = 300


@app.route("/api/run", methods=["POST", "GET"])
def run_collector():
    global _last_records, _last_run_info, _run_progress
    log.info("Run collector requested")
    load_dotenv(ROOT / ".env", override=True)
    try:
        from src.pipeline.collector import run_collectors
        import threading
        result = []
        exc_holder = []

        def on_progress(source_name: str, count: int):
            _run_progress[source_name] = count
            # Expose partial results so the table can show records while run is in progress
            global _last_records, _last_run_info
            _last_records = [_record_to_dict(r) for r in result]
            _last_run_info = {"count": len(result), "error": None}

        def run():
            try:
                _run_progress["running"] = True
                for name in SOURCE_NAMES_ACTIVE:
                    _run_progress[name] = 0
                run_collectors(_out_list=result, progress_callback=on_progress)
            except Exception as e:
                exc_holder.append(e)
            finally:
                _run_progress["running"] = False

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(timeout=RUN_TIMEOUT_SECONDS)
        if thread.is_alive():
            # Partial result: URLhaus + MalwareBazaar (and maybe VT) run first, so we may have data
            records = result
            _last_records = [_record_to_dict(r) for r in records]
            _last_run_info = {"count": len(records), "error": f"Timed out after {RUN_TIMEOUT_SECONDS}s. {len(records)} records so far."}
            out = {"ok": True, "count": len(records), "error": _last_run_info["error"], "partial": True}
            if len(records) == 0:
                load_dotenv(ROOT / ".env", override=True)
                out["env_path"] = str(ROOT / ".env")
                out["env_exists"] = (ROOT / ".env").exists()
                out["hint"] = _no_data_hint()
            return jsonify(out)
        if exc_holder:
            raise exc_holder[0]
        records = result
        _last_records = [_record_to_dict(r) for r in records]
        _last_run_info = {"count": len(records), "error": None}
        out = {"ok": True, "count": len(records), "error": None}
        if len(records) == 0:
            load_dotenv(ROOT / ".env", override=True)  # re-read so hint reflects current .env
            out["hint"] = _no_data_hint()
            out["env_path"] = str(ROOT / ".env")
            out["env_exists"] = (ROOT / ".env").exists()
        return jsonify(out)
    except Exception as e:
        log.exception("Collector run failed")
        err_msg = str(e) if e else "Unknown error"
        if not isinstance(err_msg, str) or not err_msg.strip():
            err_msg = "Unknown error (check server logs)"
        _last_run_info = {"count": 0, "error": err_msg}
        return jsonify({"ok": False, "count": 0, "error": err_msg}), 500


def _diagnose_one_source(name: str, check_fn, timeout_sec: int = 20) -> dict:
    """Run a single source check with timeout; returns dict with key_set, records, message."""
    from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
    with ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(check_fn)
        try:
            out = fut.result(timeout=timeout_sec)
            return out
        except FuturesTimeoutError:
            return {"key_set": True, "records": 0, "message": f"Check timed out after {timeout_sec}s"}
        except Exception as e:
            return {"key_set": True, "records": 0, "message": str(e)[:200]}


@app.route("/api/diagnose")
def diagnose():
    """Run a quick check on each source in parallel and return status (for 'Check setup' in UI)."""
    import os
    from concurrent.futures import ThreadPoolExecutor, as_completed

    load_dotenv(ROOT / ".env", override=True)
    result = {"env_exists": (ROOT / ".env").exists(), "sources": {}}
    abuse_key = os.getenv("ABUSE_CH_AUTH_KEY", "").strip()
    abuseipdb_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()

    try:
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
    except Exception as e:
        result["sources"]["error"] = {"message": f"Could not load collectors: {e}"}
        return jsonify(result)

    def check_spamhausdrop():
        recs = SpamhausDropAdapter().fetch(limit=50)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_dshield():
        recs = DShieldAdapter().fetch(limit=50)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_stopforumspam():
        recs = StopForumSpamAdapter().fetch(limit=50)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_greensnow():
        recs = GreenSnowAdapter().fetch(limit=50)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_emergingthreats():
        recs = EmergingThreatsAdapter().fetch(limit=50)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_firehol():
        recs = FireHOLAdapter().fetch(limit=50)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_urlhaus():
        if not abuse_key:
            return {"key_set": False, "records": 0, "message": "ABUSE_CH_AUTH_KEY not set. Get key at https://auth.abuse.ch/"}
        recs = URLhausAdapter(auth_key=abuse_key).fetch(limit=10)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_malwarebazaar():
        if not abuse_key:
            return {"key_set": False, "records": 0, "message": "Set ABUSE_CH_AUTH_KEY"}
        recs = MalwareBazaarAdapter(auth_key=abuse_key).fetch(limit=10)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_threatfox():
        if not abuse_key:
            return {"key_set": False, "records": 0, "message": "Set ABUSE_CH_AUTH_KEY"}
        recs = ThreatFoxAdapter(auth_key=abuse_key).fetch(days=1, limit=50)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_openphish():
        recs = OpenPhishAdapter().fetch(limit=20)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_phishdestroy():
        recs = PhishDestroyAdapter().fetch(limit=50)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_blocklistde():
        recs = BlocklistDeAdapter().fetch(limit=50, time_seconds=3600)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_sslbl():
        recs = SSLBLAdapter().fetch(limit=50)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    def check_abuseipdb():
        recs = AbuseIPDBAdapter(api_key=abuseipdb_key or None).fetch(limit=50)
        return {"key_set": bool(abuseipdb_key), "records": len(recs), "message": f"OK: {len(recs)} records" if abuseipdb_key else "ABUSEIPDB_API_KEY not set"}

    def check_binarydefense():
        recs = BinaryDefenseAdapter().fetch(limit=50)
        return {"key_set": True, "records": len(recs), "message": f"OK: {len(recs)} records"}

    checks = [
        ("spamhausdrop", check_spamhausdrop, 15),
        ("dshield", check_dshield, 15),
        ("stopforumspam", check_stopforumspam, 15),
        ("greensnow", check_greensnow, 15),
        ("emergingthreats", check_emergingthreats, 15),
        ("firehol", check_firehol, 15),
        ("urlhaus", check_urlhaus, 15),
        ("malwarebazaar", check_malwarebazaar, 15),
        ("threatfox", check_threatfox, 15),
        ("openphish", check_openphish, 15),
        ("phishdestroy", check_phishdestroy, 15),
        ("blocklistde", check_blocklistde, 15),
        ("sslbl", check_sslbl, 15),
        ("abuseipdb", check_abuseipdb, 15),
        ("binarydefense", check_binarydefense, 15),
    ]
    with ThreadPoolExecutor(max_workers=15) as executor:
        future_to_name = {executor.submit(_diagnose_one_source, name, fn, to): name for name, fn, to in checks}
        for future in as_completed(future_to_name.keys(), timeout=35):
            name = future_to_name[future]
            try:
                result["sources"][name] = future.result()
            except Exception as e:
                result["sources"][name] = {"key_set": True, "records": 0, "message": str(e)[:200]}

    return jsonify(result)


@app.route("/api/progress")
def progress():
    """Return current per-source counts while a run is in progress."""
    return jsonify(_run_progress)


@app.route("/api/sources")
def api_sources():
    """Return count and list of integrated threat sources."""
    return jsonify({
        "count": SOURCES_INTEGRATED,
        "sources": SOURCE_NAMES_ACTIVE,
    })


@app.route("/api/records")
def get_records():
    source = request.args.get("source")
    obs_type = request.args.get("type")
    search = (request.args.get("search") or "").strip().lower()
    tag = (request.args.get("tag") or "").strip().lower()
    records = list(_last_records)
    if source:
        records = [r for r in records if r.get("source") == source]
    if obs_type:
        records = [r for r in records if r.get("type") == obs_type]
    if search:
        records = [r for r in records if search in (r.get("value") or "").lower()]
    if tag:
        records = [r for r in records if tag in [str(t).lower() for t in (r.get("tags") or [])]]
    try:
        limit = min(int(request.args.get("limit", 2000)), 50000)
    except Exception:
        limit = 2000
    if limit > 0:
        records = records[:limit]
    return jsonify({
        "records": records,
        "total": len(_last_records),
        "last_run": _last_run_info,
    })


INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Threat Collector</title>
  <style>
    :root {
      --bg: #0d1117; --card: #161b22; --text: #e6edf3; --muted: #8b949e; --border: #30363d;
      --blue: #58a6ff; --green: #3fb950; --orange: #d29922; --red: #f85149; --purple: #a371f7; --pink: #db61a2; --cyan: #39c5cf; --lime: #7ee787; --amber: #e3b341; --coral: #ff7b72;
    }
    * { box-sizing: border-box; }
    body { font-family: 'Segoe UI', system-ui, sans-serif; background: linear-gradient(145deg, #0d1117 0%, #161b22 50%); color: var(--text); margin: 0; padding: 1.25rem; min-height: 100vh; }
    h1 { font-size: 1.5rem; margin: 0 0 0.75rem; color: var(--cyan); }
    .toolbar { display: flex; gap: 0.6rem; align-items: center; flex-wrap: wrap; margin-bottom: 0.75rem; }
    button { border: none; padding: 0.5rem 1rem; border-radius: 8px; cursor: pointer; font-weight: 600; }
    #runBtn { background: linear-gradient(135deg, var(--green), #2ea043); color: #fff; }
    #runBtn:hover { filter: brightness(1.1); }
    #diagnoseBtn { background: var(--card); color: var(--blue); border: 1px solid var(--border); }
    button:disabled { opacity: 0.6; cursor: not-allowed; }
    select, input[type="text"] { background: var(--card); color: var(--text); border: 1px solid var(--border); padding: 0.45rem 0.6rem; border-radius: 6px; font-size: 0.9rem; }
    input[type="text"]::placeholder { color: var(--muted); }
    .stats { color: var(--muted); font-size: 0.9rem; }
    .filters { display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap; margin-bottom: 0.75rem; padding: 0.6rem; background: var(--card); border-radius: 8px; border: 1px solid var(--border); }
    .filters label { color: var(--muted); font-size: 0.85rem; }
    .table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; background: var(--card); }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; padding: 0.5rem 0.65rem; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; font-size: 0.75rem; text-transform: uppercase; }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: rgba(255,255,255,0.04); }
    .value { font-family: ui-monospace, monospace; font-size: 0.85rem; max-width: 320px; overflow: hidden; text-overflow: ellipsis; }
    .source { font-weight: 600; }
    .type { color: var(--blue); }
    .msg { padding: 0.6rem 0.75rem; border-radius: 8px; margin-bottom: 0.75rem; }
    .msg.info { background: rgba(56,139,253,0.15); color: var(--blue); }
    .msg.err { background: rgba(248,81,73,0.15); color: var(--red); }
    .help { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; margin-bottom: 1rem; color: var(--muted); font-size: 0.9rem; }
    .help a { color: var(--blue); }
    #diagnoseResult { margin-top: 0.5rem; }
    #diagnoseResult summary { cursor: pointer; color: var(--blue); }
    #diagnoseResult .source { margin: 0.35rem 0; padding: 0.35rem 0.5rem; background: var(--bg); border-radius: 4px; font-size: 0.85rem; }
    #diagnoseResult .source.ok { border-left: 3px solid var(--green); }
    #diagnoseResult .source.fail { border-left: 3px solid var(--red); }
    #progressBox { display: none; background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 0.6rem 0.75rem; margin-bottom: 0.75rem; }
    #progressBox.visible { display: block; }
    #progressBox .p-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.4rem; }
    #progressBox .p-cell { display: flex; align-items: center; gap: 0.35rem; padding: 0.35rem 0.5rem; border-radius: 6px; background: var(--bg); font-size: 0.8rem; }
    #progressBox .p-name { font-weight: 600; min-width: 4.2em; color: var(--muted); }
    #progressBox .p-count { font-weight: 700; min-width: 2.2em; }
    #progressBox .p-bar-wrap { flex: 1; min-width: 0; height: 6px; background: rgba(0,0,0,0.3); border-radius: 3px; overflow: hidden; }
    #progressBox .p-bar { height: 100%; border-radius: 3px; transition: width 0.25s; }
    .source-count { font-size: 0.7rem; font-weight: normal; color: var(--muted); margin-left: 0.5rem; }
  </style>
</head>
<body>
  <h1>Threat Collector <span class="source-count" id="sourcesCount">Sources integrated: 15</span></h1>
  <div class="toolbar">
    <button id="runBtn">Run collector</button>
    <button id="diagnoseBtn">Check setup</button>
    <span class="stats" id="stats">No data yet. Click "Run collector" to fetch from 15 threat sources.</span>
  </div>
  <div class="filters">
    <label>Source</label>
    <select id="filterSource"><option value="">All</option><option value="spamhausdrop">Spamhaus DROP</option><option value="dshield">DShield</option><option value="stopforumspam">StopForumSpam</option><option value="greensnow">GreenSnow</option><option value="emergingthreats">Emerging Threats</option><option value="firehol">FireHOL</option><option value="urlhaus">URLhaus</option><option value="malwarebazaar">MalwareBazaar</option><option value="threatfox">ThreatFox</option><option value="openphish">OpenPhish</option><option value="phishdestroy">PhishDestroy</option><option value="blocklistde">Blocklist.de</option><option value="sslbl">SSLBL</option><option value="abuseipdb">AbuseIPDB</option><option value="binarydefense">Binary Defense</option></select>
    <label>Type</label>
    <select id="filterType"><option value="">All</option><option value="ipv4-addr">IPv4</option><option value="ipv6-addr">IPv6</option><option value="domain-name">Domain</option><option value="url">URL</option><option value="file">File</option><option value="email-addr">Email</option></select>
    <label>Search value</label>
    <input type="text" id="filterSearch" placeholder="e.g. .com or 192.168" style="width:140px;">
    <label>Tag</label>
    <input type="text" id="filterTag" placeholder="e.g. phishing" style="width:100px;">
    <label>Show</label>
    <select id="filterLimit"><option value="500">500</option><option value="1000">1000</option><option value="2000" selected>2000</option><option value="99999">All</option></select>
  </div>
  <div id="msg"></div>
  <div id="progressBox">
    <div style="margin-bottom:0.35rem;color:var(--muted);font-size:0.8rem;">Records per source</div>
    <div class="p-grid">
    <div class="p-cell"><span class="p-name">Spamhaus DROP</span><span class="p-count" id="p-spamhausdrop">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-spamhausdrop" style="width:0%;background:var(--purple)"></div></div></div>
    <div class="p-cell"><span class="p-name">DShield</span><span class="p-count" id="p-dshield">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-dshield" style="width:0%;background:var(--blue)"></div></div></div>
    <div class="p-cell"><span class="p-name">StopForumSpam</span><span class="p-count" id="p-stopforumspam">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-stopforumspam" style="width:0%;background:var(--orange)"></div></div></div>
    <div class="p-cell"><span class="p-name">GreenSnow</span><span class="p-count" id="p-greensnow">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-greensnow" style="width:0%;background:var(--lime)"></div></div></div>
    <div class="p-cell"><span class="p-name">Emerging Threats</span><span class="p-count" id="p-emergingthreats">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-emergingthreats" style="width:0%;background:var(--pink)"></div></div></div>
    <div class="p-cell"><span class="p-name">FireHOL</span><span class="p-count" id="p-firehol">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-firehol" style="width:0%;background:var(--cyan)"></div></div></div>
    <div class="p-cell"><span class="p-name">URLhaus</span><span class="p-count" id="p-urlhaus">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-urlhaus" style="width:0%;background:var(--green)"></div></div></div>
    <div class="p-cell"><span class="p-name">MalwareBazaar</span><span class="p-count" id="p-malwarebazaar">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-malwarebazaar" style="width:0%;background:var(--orange)"></div></div></div>
    <div class="p-cell"><span class="p-name">ThreatFox</span><span class="p-count" id="p-threatfox">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-threatfox" style="width:0%;background:var(--red)"></div></div></div>
    <div class="p-cell"><span class="p-name">OpenPhish</span><span class="p-count" id="p-openphish">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-openphish" style="width:0%;background:var(--pink)"></div></div></div>
    <div class="p-cell"><span class="p-name">PhishDestroy</span><span class="p-count" id="p-phishdestroy">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-phishdestroy" style="width:0%;background:var(--cyan)"></div></div></div>
    <div class="p-cell"><span class="p-name">Blocklist.de</span><span class="p-count" id="p-blocklistde">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-blocklistde" style="width:0%;background:var(--lime)"></div></div></div>
    <div class="p-cell"><span class="p-name">SSLBL</span><span class="p-count" id="p-sslbl">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-sslbl" style="width:0%;background:var(--amber)"></div></div></div>
    <div class="p-cell"><span class="p-name">AbuseIPDB</span><span class="p-count" id="p-abuseipdb">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-abuseipdb" style="width:0%;background:var(--coral)"></div></div></div>
    <div class="p-cell"><span class="p-name">Binary Defense</span><span class="p-count" id="p-binarydefense">0</span><div class="p-bar-wrap"><div class="p-bar" id="bar-binarydefense" style="width:0%;background:var(--green)"></div></div></div>
    </div>
  </div>
  <div class="help" id="helpBox">
    <strong>No data?</strong> Click <strong>Check setup</strong> to see which keys are missing or failing:
    <ul style="margin: 0.5rem 0 0 1.2rem;">
      <li><strong>Spamhaus DROP, DShield, StopForumSpam, GreenSnow, Emerging Threats, FireHOL</strong>: no key (free blocklists)</li>
      <li><strong>URLhaus, MalwareBazaar, ThreatFox</strong>: <code>ABUSE_CH_AUTH_KEY</code> in <code>.env</code> — <a href="https://auth.abuse.ch/" target="_blank" rel="noopener">Get free key</a></li>
      <li><strong>OpenPhish, PhishDestroy, Blocklist.de, SSLBL, Binary Defense</strong>: no key (free feeds)</li>
      <li><strong>AbuseIPDB</strong>: <code>ABUSEIPDB_API_KEY</code> — <a href="https://www.abuseipdb.com/account/api" target="_blank" rel="noopener">Free blacklist</a>. Free tier: 5 blacklist requests/day (resets midnight UTC).</li>
    </ul>
    Put keys in <code>.env</code> in the project root, then restart the UI and click <strong>Run collector</strong>.
  </div>
  <details id="diagnoseResult" style="display: none;"></details>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Type</th><th>Value</th><th>Source</th><th>First seen</th><th>Tags</th></tr></thead>
      <tbody id="tbody"></tbody>
    </table>
  </div>
  <script>
    const runBtn = document.getElementById('runBtn');
    const stats = document.getElementById('stats');
    const tbody = document.getElementById('tbody');
    const msg = document.getElementById('msg');
    const filterSource = document.getElementById('filterSource');
    const filterType = document.getElementById('filterType');
    const filterSearch = document.getElementById('filterSearch');
    const filterTag = document.getElementById('filterTag');
    const filterLimit = document.getElementById('filterLimit');
    const diagnoseBtn = document.getElementById('diagnoseBtn');

    function showMsg(text, isError) {
      msg.innerHTML = text ? '<div class="msg ' + (isError ? 'err' : 'info') + '">' + text + '</div>' : '';
    }

    function loadRecords() {
      const params = new URLSearchParams();
      if (filterSource.value) params.set('source', filterSource.value);
      if (filterType.value) params.set('type', filterType.value);
      if (filterSearch.value.trim()) params.set('search', filterSearch.value.trim());
      if (filterTag.value.trim()) params.set('tag', filterTag.value.trim());
      var limit = filterLimit.value ? parseInt(filterLimit.value, 10) : 2000;
      if (limit > 0) params.set('limit', String(limit));
      fetch('/api/records?' + params).then(r => r.json()).then(data => {
        var err = data.last_run && data.last_run.error;
        stats.textContent = 'Total: ' + data.total + ' records' + (err ? ' (last run: ' + String(err) + ')' : '');
        document.getElementById('helpBox').style.display = data.total > 0 ? 'none' : 'block';
        var records = data.records || [];
        var rows = records.map(r =>
          '<tr><td class="type">' + r.type + '</td><td class="value" title="' + (r.value || '').replace(/"/g, '&quot;') + '">' + (r.value || '').replace(/</g, '&lt;') + '</td><td class="source">' + r.source + '</td><td>' + (r.first_seen || '-') + '</td><td>' + (r.tags || []).join(', ') + '</td></tr>'
        ).join('');
        if (records.length > 0 && data.total > records.length) {
          rows += '<tr><td colspan="5" style="color:var(--muted);padding:0.5rem;">Showing ' + records.length + ' of ' + data.total + ' — adjust filters or limit.</td></tr>';
        }
        tbody.innerHTML = rows;
      });
    }

    filterSource.onchange = filterType.onchange = filterTag.onchange = filterLimit.onchange = loadRecords;
    var searchDebounce = null;
    filterSearch.oninput = function() { clearTimeout(searchDebounce); searchDebounce = setTimeout(loadRecords, 350); };

    diagnoseBtn.onclick = function() {
      diagnoseBtn.disabled = true;
      var el = document.getElementById('diagnoseResult');
      el.style.display = 'block';
      el.innerHTML = '<summary>Setup check result</summary><p>Checking… (up to 30s)</p>';
      var controller = new AbortController();
      var timeoutId = setTimeout(function() { controller.abort(); }, 50000);
      fetch('/api/diagnose', { signal: controller.signal }).then(function(r) {
        clearTimeout(timeoutId);
        if (!r.ok) throw new Error('Server returned ' + r.status);
        return r.json();
      }).then(function(data) {
        diagnoseBtn.disabled = false;
        var html = '<summary>Setup check result</summary>';
        html += '<p style="margin:0.4rem 0;">.env file: ' + (data.env_exists ? 'found' : 'NOT FOUND – copy config/.env.example to .env') + '</p>';
        if (data.sources && data.sources.error) {
          html += '<div class="source fail">' + (data.sources.error.message || 'Error') + '</div>';
        }
        ['spamhausdrop','dshield','stopforumspam','greensnow','emergingthreats','firehol','urlhaus','malwarebazaar','threatfox','openphish','phishdestroy','blocklistde','sslbl','abuseipdb','binarydefense'].forEach(function(name) {
          var s = (data.sources && data.sources[name]) || {};
          var cls = s.records > 0 ? 'ok' : 'fail';
          html += '<div class="source ' + cls + '"><strong>' + name + '</strong>: ' + (s.message || '') + '</div>';
        });
        el.innerHTML = html;
        el.open = true;
      }).catch(function(e) {
        clearTimeout(timeoutId);
        diagnoseBtn.disabled = false;
        var msg = e.name === 'AbortError' ? 'Setup check timed out (50s).' : ('Request failed: ' + e.message + '. Check server logs.');
        el.innerHTML = '<summary>Setup check result</summary><p class="msg err">' + msg + '</p>';
      });
    };

    var progressInterval = null;
    var sourceNames = ['spamhausdrop','dshield','stopforumspam','greensnow','emergingthreats','firehol','urlhaus','malwarebazaar','threatfox','openphish','phishdestroy','blocklistde','sslbl','abuseipdb','binarydefense'];
    function updateProgressUI(p) {
      var cap = 500;
      var totalSoFar = 0;
      sourceNames.forEach(function(name) {
        var n = (p && typeof p[name] === 'number') ? p[name] : 0;
        totalSoFar += n;
        document.getElementById('p-' + name).textContent = n;
        var pct = cap > 0 ? Math.min(100, (n / cap) * 100) : 0;
        document.getElementById('bar-' + name).style.width = pct + '%';
      });
      if (p && p.running) {
        stats.textContent = 'Total so far: ' + totalSoFar + ' records (running…)';
      }
    }
    runBtn.onclick = function() {
      runBtn.disabled = true;
      document.getElementById('progressBox').classList.add('visible');
      var zeroProgress = {}; sourceNames.forEach(function(n) { zeroProgress[n] = 0; }); updateProgressUI(zeroProgress);
      showMsg('Running collector…', false);
      progressInterval = setInterval(function() {
        fetch('/api/progress').then(function(r) { return r.json(); }).then(function(p) {
          updateProgressUI(p);
          if (p && p.running) { loadRecords(); }
        }).catch(function() {});
      }, 800);
      var controller = new AbortController();
      var timeoutId = setTimeout(function() { controller.abort(); }, 360000);
      fetch('/api/run', { method: 'POST', signal: controller.signal }).then(function(r) {
        clearTimeout(timeoutId);
        if (progressInterval) { clearInterval(progressInterval); progressInterval = null; }
        return r.json();
      }).then(function(data) {
        if (progressInterval) { clearInterval(progressInterval); progressInterval = null; }
        fetch('/api/progress').then(function(r) { return r.json(); }).then(updateProgressUI).catch(function() {});
        runBtn.disabled = false;
        if (data.ok) {
          stats.textContent = 'Total: ' + (data.count || 0) + ' records';
          if (data.count === 0) {
            var envNote = (data.env_path != null) ? ' [.env: ' + (data.env_exists ? 'found at ' + data.env_path : 'NOT FOUND at ' + data.env_path) + ']' : '';
            showMsg('Collected 0 records. ' + (data.hint || '') + envNote, true);
          } else if (data.partial) {
            showMsg('Collected ' + data.count + ' records (timed out).', false);
          } else {
            showMsg('Collected ' + data.count + ' records.', false);
          }
          loadRecords();
        } else {
          showMsg('Error: ' + (data.error || 'Unknown'), true);
          loadRecords();
        }
      }).catch(function(e) {
        if (progressInterval) { clearInterval(progressInterval); progressInterval = null; }
        runBtn.disabled = false;
        var msg = e.name === 'AbortError' ? 'Request timed out. Set pulse_limit: 3 in config/config.yaml and try again.' : ('Request failed: ' + e.message);
        showMsg(msg, true);
        loadRecords();
      });
    };

    fetch('/api/sources').then(function(r) { return r.json(); }).then(function(d) {
      var el = document.getElementById('sourcesCount');
      if (el && d && typeof d.count === 'number') el.textContent = 'Sources integrated: ' + d.count;
    }).catch(function() {});
    loadRecords();
  </script>
</body>
</html>
"""


def main():
    import argparse
    p = argparse.ArgumentParser(description="Threat Collector web UI")
    p.add_argument("--host", default="127.0.0.1", help="Bind host")
    p.add_argument("--port", type=int, default=5050, help="Port")
    args = p.parse_args()
    env_file = ROOT / ".env"
    load_dotenv(env_file, override=True)
    log.info("Threat Collector UI: http://%s:%s", args.host, args.port)
    log.info(".env: %s (exists: %s)", env_file, env_file.exists())
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
