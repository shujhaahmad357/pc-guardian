"""SQLite storage shared by the PC Guardian agent and app."""
import os, json, glob, sqlite3
from datetime import datetime, timedelta

BASE = os.environ.get("PG_BASE", r"C:\AIAgent")
DB = os.path.join(BASE, "guardian.db")
KEEP_DAYS = 90

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, day TEXT NOT NULL, time TEXT NOT NULL,
    action TEXT NOT NULL, origin TEXT, bundle_status TEXT,
    path TEXT NOT NULL, dest TEXT, folder TEXT, filename TEXT, ext TEXT,
    size_bytes INTEGER, hidden INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0,1)),
    entropy REAL, risk_level TEXT NOT NULL DEFAULT 'LOW',
    reasons TEXT, tags TEXT, companions TEXT);
CREATE TABLE IF NOT EXISTS trusted_files (path TEXT PRIMARY KEY, trusted_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS quarantine (
    stored_name TEXT PRIMARY KEY, original_path TEXT NOT NULL, quarantined_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS imported_logs (name TEXT PRIMARY KEY);
CREATE INDEX IF NOT EXISTS idx_events_day_time ON events(day, time);
CREATE INDEX IF NOT EXISTS idx_events_risk ON events(risk_level);
CREATE INDEX IF NOT EXISTS idx_events_folder ON events(folder);
CREATE TABLE IF NOT EXISTS net_log (day TEXT NOT NULL, time TEXT NOT NULL, hour INTEGER NOT NULL, app TEXT NOT NULL, remote TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_net_day ON net_log(day);
CREATE TABLE IF NOT EXISTS metrics (ts TEXT PRIMARY KEY, cpu REAL, ram REAL, disk REAL, battery REAL);
"""

def connect():
    os.makedirs(BASE, exist_ok=True)
    c = sqlite3.connect(DB, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    return c

def run(sql, args=()):
    c = connect()
    try:
        with c:
            return c.execute(sql, args).fetchall()
    finally:
        c.close()

def today():
    return datetime.now().strftime("%Y-%m-%d")

def init(keep_days=KEEP_DAYS):
    c = connect()
    try:
        with c:
            c.executescript(SCHEMA)
        for f in glob.glob(os.path.join(BASE, "logs", "raw_events_*.jsonl")):
            name = os.path.basename(f)
            if c.execute("SELECT 1 FROM imported_logs WHERE name=?", (name,)).fetchone():
                continue
            with c, open(f, encoding="utf-8") as fh:
                for line in fh:
                    try: e = json.loads(line)
                    except ValueError: continue
                    _insert(c, name[11:21], e)
                c.execute("INSERT INTO imported_logs VALUES (?)", (name,))
        cutoff = (datetime.now() - timedelta(days=keep_days)).strftime("%Y-%m-%d")
        with c:
            c.execute("DELETE FROM events WHERE day < ?", (cutoff,))
            c.execute("DELETE FROM net_log WHERE day < ?", (cutoff,))
            c.execute("DELETE FROM metrics WHERE ts < ?", (cutoff,))
    finally:
        c.close()

def _insert(c, day, e):
    p = e.get("dest") or e.get("path") or ""
    c.execute("""INSERT INTO events (day,time,action,origin,bundle_status,path,dest,folder,filename,ext,size_bytes,
                 hidden,entropy,risk_level,reasons,tags,companions) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
              (day, e.get("time", ""), e.get("action", ""), e.get("origin"), e.get("bundle_status"),
               e.get("path", ""), e.get("dest"), os.path.dirname(p), os.path.basename(p), e.get("ext"),
               e.get("size_bytes"), int(bool(e.get("hidden"))), e.get("entropy"), e.get("risk_level") or "LOW",
               json.dumps(e.get("risk_reasons") or []), json.dumps(e.get("threat_tags") or []),
               json.dumps(e.get("companions") or [])))

def add_event(e):
    c = connect()
    try:
        with c:
            _insert(c, today(), e)
    finally:
        c.close()

def _entry(r):
    return {"time": r["time"], "action": r["action"], "origin": r["origin"], "bundle_status": r["bundle_status"],
            "companions": json.loads(r["companions"] or "[]"), "path": r["path"], "dest": r["dest"], "ext": r["ext"],
            "size_bytes": r["size_bytes"], "hidden": bool(r["hidden"]), "entropy": r["entropy"],
            "risk_level": r["risk_level"], "risk_reasons": json.loads(r["reasons"] or "[]"),
            "threat_tags": json.loads(r["tags"] or "[]")}

def events_for_day(day=None):
    return [_entry(r) for r in run("SELECT * FROM events WHERE day=? ORDER BY id", (day or today(),))]

def count_day(day=None):
    return run("SELECT COUNT(*) n FROM events WHERE day=?", (day or today(),))[0]["n"]

def summary(day=None, limit=1000):
    day = day or today()
    rows = run("""SELECT e.*, (t.path IS NOT NULL) AS trusted FROM events e
                  LEFT JOIN trusted_files t ON t.path = COALESCE(e.dest, e.path)
                  WHERE e.day=? ORDER BY e.id DESC LIMIT ?""", (day, limit))
    stats = run("""SELECT COUNT(*) total, COALESCE(SUM(hidden),0) hidden,
                   COALESCE(SUM(risk_level IN ('HIGH','MEDIUM') AND t.path IS NULL),0) flagged
                   FROM events e LEFT JOIN trusted_files t ON t.path = COALESCE(e.dest, e.path) WHERE e.day=?""", (day,))[0]
    hours = [0] * 24
    for r in run("SELECT CAST(substr(time,1,2) AS INTEGER) h, COUNT(*) n FROM events WHERE day=? GROUP BY h", (day,)):
        if 0 <= r["h"] < 24: hours[r["h"]] = r["n"]
    return {"rows": [dict(_entry(r), trusted=bool(r["trusted"])) for r in rows], "total": stats["total"],
            "flagged": stats["flagged"], "hidden": stats["hidden"], "hours": hours}

def trusted():
    return {r["path"] for r in run("SELECT path FROM trusted_files")}

def trust(path):
    run("INSERT OR REPLACE INTO trusted_files VALUES (?,?)", (path, datetime.now().isoformat(timespec="seconds")))

def quarantine_add(name, original):
    run("INSERT INTO quarantine VALUES (?,?,?)", (name, original, datetime.now().isoformat(timespec="seconds")))

def quarantine_list():
    return [[r["stored_name"], r["original_path"]] for r in run("SELECT * FROM quarantine ORDER BY quarantined_at DESC")]

def quarantine_pop(name):
    r = run("SELECT original_path FROM quarantine WHERE stored_name=?", (name,))
    run("DELETE FROM quarantine WHERE stored_name=?", (name,))
    return r[0]["original_path"] if r else None

def log_net(rows):
    n = datetime.now()
    c = connect()
    try:
        with c:
            c.executemany("INSERT INTO net_log VALUES (?,?,?,?,?)", [(today(), n.strftime("%H:%M:%S"), n.hour, a, r) for a, r in rows])
    finally:
        c.close()

def night_net(days=7):
    since = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")
    return [[r["app"], r["n"], r["t"]] for r in run("SELECT app, COUNT(DISTINCT remote) n, COUNT(*) t FROM net_log WHERE hour < 6 AND day >= ? GROUP BY app ORDER BY n DESC LIMIT 15", (since,))]

def log_metric(cpu, ram, disk, battery):
    run("INSERT OR REPLACE INTO metrics VALUES (?,?,?,?,?)", (datetime.now().strftime("%Y-%m-%d %H:%M"), cpu, ram, disk, battery))

def trends(n=24):
    rows = run("SELECT * FROM (SELECT * FROM metrics ORDER BY ts DESC LIMIT ?) ORDER BY ts", (n,))
    return {k: [r[k] for r in rows] for k in ("cpu", "ram", "disk", "battery")}
