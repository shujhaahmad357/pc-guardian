import os
import re
import sys
import json
import math
import time
import socket
import ctypes
import threading
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
try:
    import ollama
except ImportError:
    ollama = None
import store
from contextlib import nullcontext

# ==========================================
# CONFIGURATION
# ==========================================
DEFAULTS = {"model_name": "qwen3.5:4b", "watch_paths": [os.path.expanduser("~")] + (["D:\\"] if os.path.exists("D:\\") else []), "report_time": "21:00", "ai_enabled": True}
try:
    with open(r"C:\AIAgent\config.json", "r", encoding="utf-8-sig") as f:
        CONFIG = {**DEFAULTS, **json.load(f)}
except (OSError, ValueError):
    CONFIG = DEFAULTS
MODEL_NAME = CONFIG["model_name"]
WATCH_PATHS = CONFIG["watch_paths"]

REPORT_FOLDER = r"C:\AIAgent\reports"
LOG_FOLDER = r"C:\AIAgent\logs"
ALERTS_QUEUE_FILE = os.path.join(LOG_FOLDER, "ui_alerts.jsonl")

REPORT_TIME = CONFIG["report_time"]
LIVE_SNAPSHOT_INTERVAL = 300
SINGLE_INSTANCE_PORT = 58432
BUNDLE_WINDOW_SECONDS = 4.0

IGNORE_DIRS = {
    "appdata", ".git", "node_modules", "__pycache__",
    ".vscode", ".qwen", "temp", "tmp", "$recycle.bin", "system volume information",
    "reports", "logs", "quarantine"
}

HIGH_RISK_EXTS = {
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".scr", ".hta", ".pif", ".dll", ".msi", ".jar"
}

ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".cab"}

TEXT_EXTENSIONS = {
    ".txt", ".md", ".py", ".cpp", ".c", ".h", ".hpp",
    ".json", ".csv", ".log", ".js", ".jsx", ".ts", ".html", ".css",
    ".ps1", ".bat", ".cmd", ".vbs", ".hta", ".wsf"
}

THREAT_PATTERNS = [
    ("Ransomware Indicator", re.compile(r"(vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit.*/set.*recoveryenabled\s+no|your files have been encrypted|ransom|decrypt_instruction)", re.I)),
    ("Worm / Lateral Spread Indicator", re.compile(r"(net\s+share|schtasks\s+/create|wmic\s+process\s+call\s+create|autorun\.inf|usb.*spread)", re.I)),
    ("Malware / Dropper / Obfuscation", re.compile(r"(frombase64string|invoke-expression|\biex\b|eval\s*\(|downloadstring|certutil\s+-urlcache|powershell.*-enc)", re.I)),
]

FILE_ATTRIBUTE_HIDDEN = 0x2
# ==========================================

os.makedirs(REPORT_FOLDER, exist_ok=True)
os.makedirs(LOG_FOLDER, exist_ok=True)

lock = threading.Lock()
last_report_date = None
_instance_socket = None
_recent_arrivals: list[tuple[float, str, str]] = []


def acquire_single_instance_lock() -> bool:
    global _instance_socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", SINGLE_INSTANCE_PORT))
        s.listen(1)
        _instance_socket = s
        return True
    except OSError:
        return False


def write_status_log(message: str):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {message}"
    try:
        with open(os.path.join(LOG_FOLDER, "agent_runtime.log"), "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass
    if sys.stdout:
        try:
            print(line, flush=True)
        except Exception:
            pass


def push_ui_alert(title: str, message: str, severity: str = "HIGH", target_path: str = "", companions: list[str] = None):
    payload = {
        "id": f"{time.time():.6f}",
        "time": datetime.now().strftime("%H:%M:%S"),
        "title": title,
        "message": message,
        "severity": severity,
        "path": target_path,
        "companions": companions or [],
    }
    try:
        with lock:
            with open(ALERTS_QUEUE_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(payload) + "\n")
    except Exception:
        pass


def is_hidden_windows(path: str) -> bool:
    name = os.path.basename(path)
    if name.startswith("."):
        return True
    if os.name == "nt":
        try:
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
            return attrs != -1 and bool(attrs & FILE_ATTRIBUTE_HIDDEN)
        except Exception:
            return False
    return False


def has_zone_identifier(path: str) -> bool:
    """Detect Windows Mark-of-the-Web (downloaded from internet) alternate data stream."""
    if os.name != "nt" or not os.path.isfile(path):
        return False
    try:
        with open(f"{path}:Zone.Identifier", "r", encoding="utf-8", errors="ignore") as f:
            data = f.read()
        return "ZoneId=3" in data or "ReferrerUrl" in data or "HostUrl" in data
    except Exception:
        return False


def classify_origin(action: str, src_path: str, dest_path: str = None) -> tuple[str, bool]:
    """Return (origin_label, is_downloaded)."""
    target = dest_path if dest_path else src_path
    low_target = target.lower()
    low_src = (src_path or "").lower()

    if "MOVED" in action:
        if any(tok in low_src for tok in (".crdownload", ".part", ".tmp", "unconfirmed ")):
            return "Downloaded (Completed)", True
        if "\\downloads\\" in low_target and "\\downloads\\" not in low_src:
            return "Downloaded / Moved into Downloads", True
        return "Moved / Renamed", False

    if "ADDED" in action:
        if "\\downloads\\" in low_target or has_zone_identifier(target):
            return "Downloaded", True
        return "Created / Added", False

    if "DELETED" in action:
        return "Deleted", False

    return "Activity", False


def calc_shannon_entropy(file_path: str, max_bytes: int = 1_048_576) -> float:
    try:
        with open(file_path, "rb") as f:
            data = f.read(max_bytes)
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        length = len(data)
        entropy = 0.0
        for c in counts:
            if c:
                p = c / length
                entropy -= p * math.log2(p)
        return round(entropy, 2)
    except Exception:
        return 0.0


def has_double_extension(filename: str) -> bool:
    parts = filename.lower().split(".")
    if len(parts) < 3:
        return False
    last_ext = "." + parts[-1]
    prev_ext = "." + parts[-2]
    decoy_exts = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".mp4", ".txt", ".zip"}
    return last_ext in HIGH_RISK_EXTS and prev_ext in decoy_exts


def scan_content_for_threats(file_path: str) -> list[str]:
    """Heuristic pattern scan for malware/virus/worm/ransomware indicators in readable files."""
    findings = []
    if not os.path.isfile(file_path):
        return findings
    ext = os.path.splitext(file_path)[1].lower()
    if ext not in TEXT_EXTENSIONS:
        return findings
    try:
        if os.path.getsize(file_path) > 512_000:
            return findings
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            sample = f.read(65_536)
        for label, pattern in THREAT_PATTERNS:
            if pattern.search(sample):
                findings.append(label)
    except Exception:
        pass
    return findings


def detect_companions(target_path: str, is_downloaded: bool) -> tuple[str, list[str]]:
    """Determine whether a file arrived alone or accompanied by other files."""
    now_ts = time.time()
    parent = os.path.dirname(target_path)
    companions = []

    with lock:
        _recent_arrivals[:] = [(t, p, d) for (t, p, d) in _recent_arrivals if now_ts - t <= BUNDLE_WINDOW_SECONDS]
        for t, p, d in _recent_arrivals:
            if p != target_path and os.path.dirname(p) == parent:
                companions.append(p)
        _recent_arrivals.append((now_ts, target_path, parent))

    # Also check if a folder or archive was added/downloaded
    ext = os.path.splitext(target_path)[1].lower()
    if os.path.isdir(target_path):
        try:
            children = [os.path.join(target_path, name) for name in os.listdir(target_path)[:15]]
            if children:
                companions.extend(children)
        except Exception:
            pass

    if companions:
        return ("Downloaded with Companion Files" if is_downloaded else "Bundled / Multi-File Arrival"), companions[:15]
    return ("Downloaded Alone" if is_downloaded else "Single File"), []


def assess_file_risk(path: str, action: str, is_downloaded: bool, companions: list[str]) -> dict:
    reasons = []
    threat_tags = []
    risk_score = 0

    if "DELETED" in action:
        return {
            "hidden": False,
            "entropy": None,
            "risk_level": "NONE",
            "reasons": [],
            "threat_tags": [],
        }

    hidden = is_hidden_windows(path)
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    is_file = os.path.isfile(path)

    if hidden:
        reasons.append("Windows hidden attribute or leading-dot hidden name")
        threat_tags.append("Hidden Payload / Stealth")
        risk_score += 2

    if has_double_extension(name):
        reasons.append("Suspicious double extension masquerading as a document/media file")
        threat_tags.append("Malware / Spoofed Extension")
        risk_score += 3

    if ext in HIGH_RISK_EXTS:
        reasons.append(f"Executable or script extension ({ext})")
        if is_downloaded:
            risk_score += 2
            threat_tags.append("Downloaded Executable / Script")
        else:
            risk_score += 1

    if ext in ARCHIVE_EXTS and is_downloaded:
        reasons.append(f"Downloaded archive ({ext}) — may contain hidden scripts or bundled payloads")
        risk_score += 1

    if companions and any(os.path.splitext(c)[1].lower() in HIGH_RISK_EXTS or is_hidden_windows(c) for c in companions):
        reasons.append("Arrived alongside executable or hidden companion files")
        threat_tags.append("Bundled / Worm-or-Dropper Pattern")
        risk_score += 2

    entropy = None
    if is_file and ext in (HIGH_RISK_EXTS | {".bin", ".dat", ".unknown", ""}):
        entropy = calc_shannon_entropy(path)
        if entropy >= 7.2:
            reasons.append(f"High byte entropy ({entropy}/8.0) — may be packed, compressed, or encrypted")
            threat_tags.append("Packed / Encrypted Binary")
            risk_score += 2

    pattern_hits = scan_content_for_threats(path)
    if pattern_hits:
        for hit in pattern_hits:
            reasons.append(f"Matched heuristic signature: {hit}")
            threat_tags.append(hit)
        risk_score += 4

    if risk_score >= 4:
        level = "HIGH"
    elif risk_score >= 2:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "hidden": hidden,
        "entropy": entropy,
        "risk_level": level,
        "reasons": reasons,
        "threat_tags": list(dict.fromkeys(threat_tags)),
    }


def should_ignore(path: str) -> bool:
    low = os.path.normcase(path)
    if any(low.startswith(os.path.normcase(p)) for p in CONFIG.get("ignore_paths", [])):
        return True
    parts = [p.lower() for p in path.split(os.sep)]
    if any(part in IGNORE_DIRS for part in parts):
        return True
    name = os.path.basename(path).lower()
    if name.startswith("~$") or name.endswith((".tmp", ".crdownload", ".part")):
        return True
    return False


def get_today_raw_log() -> str:
    today = datetime.now().strftime("%Y-%m-%d")
    return os.path.join(LOG_FOLDER, f"raw_events_{today}.jsonl")


def record_event(action: str, path: str, dest_path: str = None):
    target_path = dest_path if dest_path else path
    if should_ignore(target_path):
        return

    size_bytes = None
    ext = os.path.splitext(target_path)[1].lower() or ("<dir>" if os.path.isdir(target_path) else "<none>")
    if os.path.isfile(target_path):
        try:
            size_bytes = os.path.getsize(target_path)
        except OSError:
            size_bytes = None

    origin, is_downloaded = classify_origin(action, path, dest_path)
    bundle_status, companions = ("N/A", []) if "DELETED" in action else detect_companions(target_path, is_downloaded)
    risk = assess_file_risk(target_path, action, is_downloaded, companions)

    entry = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "action": action,
        "origin": origin,
        "bundle_status": bundle_status,
        "companions": companions,
        "path": path,
        "dest": dest_path,
        "ext": ext,
        "size_bytes": size_bytes,
        "hidden": risk["hidden"],
        "entropy": risk["entropy"],
        "risk_level": risk["risk_level"],
        "risk_reasons": risk["reasons"],
        "threat_tags": risk["threat_tags"],
    }

    store.add_event(entry)

    # Alert popup trigger for HIGH risk, hidden files, or multi-file/companion arrivals
    if "DELETED" not in action:
        if risk["risk_level"] == "HIGH" or risk["threat_tags"]:
            comp_names = [os.path.basename(c) for c in companions]
            extra = f" Also arrived with: {', '.join(comp_names)}." if comp_names else " File arrived alone."
            push_ui_alert(
                title=f"Security Threat Alert ({risk['risk_level']} Risk)",
                message=f"{os.path.basename(target_path)} [{origin} — {bundle_status}]. Reasons: {'; '.join(risk['reasons'])}.{extra}",
                severity="HIGH",
                target_path=target_path,
                companions=companions,
            )
        elif companions or (is_downloaded and risk["hidden"]):
            comp_names = [os.path.basename(c) for c in companions]
            desc = (
                f"{os.path.basename(target_path)} was NOT alone ({origin}) — accompanied by: {', '.join(comp_names)}."
                if comp_names
                else f"{os.path.basename(target_path)} is a hidden file ({origin})."
            )
            push_ui_alert(
                title="Companion / Hidden File Notice",
                message=desc,
                severity="MEDIUM",
                target_path=target_path,
                companions=companions,
            )

    if risk["risk_level"] in ("MEDIUM", "HIGH") or companions:
        write_status_log(f"[{origin} | {bundle_status} | {risk['risk_level']}] {target_path}")


class DeviceMonitorHandler(FileSystemEventHandler):
    def on_created(self, event):
        time.sleep(0.25)
        record_event("FOLDER_ADDED" if event.is_directory else "FILE_ADDED", event.src_path)

    def on_deleted(self, event):
        record_event("FOLDER_DELETED" if event.is_directory else "FILE_DELETED", event.src_path)

    def on_moved(self, event):
        time.sleep(0.25)
        record_event(
            "FOLDER_MOVED" if event.is_directory else "FILE_MOVED",
            event.src_path,
            event.dest_path,
        )


def write_live_daily_snapshot():
    today = datetime.now().strftime("%Y-%m-%d")
    events = store.events_for_day(today)

    if not events:
        return

    actions = {}
    flagged = []
    for ev in events:
        act = ev.get("action", "UNKNOWN")
        actions[act] = actions.get(act, 0) + 1
        if ev.get("risk_level") in ("MEDIUM", "HIGH") or ev.get("hidden") or ev.get("companions"):
            flagged.append(ev)

    snapshot_path = os.path.join(REPORT_FOLDER, f"Live_Tracker_{today}.md")
    lines = [
        f"# Live All-Day PC Activity Tracker — {today}",
        f"- **Last updated:** {datetime.now().strftime('%H:%M:%S')}",
        f"- **Total events captured today:** {len(events)}",
        f"- **Flagged / Hidden / Bundled items today:** {len(flagged)}",
        "",
        "## Action Breakdown",
    ]
    for k, v in sorted(actions.items()):
        lines.append(f"- **{k}:** {v}")

    lines.append("\n## Flagged, Hidden & Companion-Alert Files Today")
    if flagged:
        for item in flagged[-30:]:
            target = item.get("dest") or item.get("path")
            origin = item.get("origin", "Activity")
            bundle = item.get("bundle_status", "")
            reasons = "; ".join(item.get("risk_reasons") or ["Hidden or bundled file"])
            lines.append(f"- `[{item.get('time')}]` **{item.get('risk_level')}** ({origin}, {bundle}) — `{target}` ({reasons})")
    else:
        lines.append("- None detected so far today.")

    lines.append("\n## Latest 25 Events")
    for item in events[-25:]:
        target = item.get("dest") or item.get("path")
        origin = item.get("origin", "Activity")
        bundle = item.get("bundle_status", "")
        lines.append(f"- `[{item.get('time')}]` **{item.get('action')}** [{origin} | {bundle}]: `{target}`")

    with open(snapshot_path, "w", encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")


# ==========================================
# AGENT TOOLS (Callable by qwen3.5:4b)
# ==========================================
def tool_read_file_snippet(file_path: str, max_chars: int = 1500) -> str:
    if not os.path.exists(file_path) or not os.path.isfile(file_path):
        return json.dumps({"error": "File does not exist or is not a file."})
    ext = os.path.splitext(file_path)[1].lower()
    if ext not in TEXT_EXTENSIONS:
        return json.dumps({"error": f"Extension '{ext}' is not supported for text preview."})
    try:
        size = os.path.getsize(file_path)
        if size > 250_000:
            return json.dumps({"error": f"File too large ({size} bytes) to preview safely."})
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            snippet = f.read(max_chars)
        return json.dumps({"file": file_path, "size_bytes": size, "snippet": snippet})
    except Exception as e:
        return json.dumps({"error": str(e)})


def tool_list_folder(folder_path: str) -> str:
    if not os.path.exists(folder_path) or not os.path.isdir(folder_path):
        return json.dumps({"error": "Folder does not exist."})
    try:
        items = []
        for entry in sorted(os.listdir(folder_path))[:40]:
            full = os.path.join(folder_path, entry)
            items.append({
                "name": entry,
                "type": "dir" if os.path.isdir(full) else "file",
                "hidden": is_hidden_windows(full),
                "size": os.path.getsize(full) if os.path.isfile(full) else None,
            })
        return json.dumps({"folder": folder_path, "items": items})
    except Exception as e:
        return json.dumps({"error": str(e)})


def tool_get_activity_stats() -> str:
    if store.count_day() == 0:
        return json.dumps({"total_events": 0})

    actions = {}
    risk_counts = {}
    hidden_count = 0
    folders = {}
    flagged_items = []
    total = 0

    with lock:
        with nullcontext():
            for ev in store.events_for_day():
                total += 1
                act = ev.get("action", "UNKNOWN")
                rl = ev.get("risk_level", "LOW")
                p = ev.get("dest") or ev.get("path", "")
                parent = os.path.dirname(p)

                actions[act] = actions.get(act, 0) + 1
                risk_counts[rl] = risk_counts.get(rl, 0) + 1
                if ev.get("hidden"):
                    hidden_count += 1
                folders[parent] = folders.get(parent, 0) + 1

                if rl in ("MEDIUM", "HIGH") or ev.get("hidden") or ev.get("companions"):
                    flagged_items.append({
                        "time": ev.get("time"),
                        "action": act,
                        "origin": ev.get("origin", ""),
                        "bundle_status": ev.get("bundle_status", ""),
                        "companions": ev.get("companions", []),
                        "path": p,
                        "risk_level": rl,
                        "hidden": ev.get("hidden"),
                        "reasons": ev.get("risk_reasons", []),
                        "threat_tags": ev.get("threat_tags", []),
                    })

    top_folders = sorted(folders.items(), key=lambda x: x[1], reverse=True)[:8]
    return json.dumps({
        "total_events": total,
        "hidden_events": hidden_count,
        "by_action": actions,
        "by_risk_level": risk_counts,
        "top_folders": [{"folder": k, "events": v} for k, v in top_folders],
        "flagged_items": flagged_items[:25],
    })


TOOLS_SPEC = [
    {
        "type": "function",
        "function": {
            "name": "tool_get_activity_stats",
            "description": "Get counts of actions, risk levels (LOW/MEDIUM/HIGH), hidden files, top folders, and flagged items.",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "tool_read_file_snippet",
            "description": "Read a snippet of a text, code, or script file to inspect suspicious or newly added content.",
            "parameters": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string", "description": "Full path to the file"},
                    "max_chars": {"type": "integer", "description": "Max characters to read (default 1500)"},
                },
                "required": ["file_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "tool_list_folder",
            "description": "List items and hidden flags inside a directory.",
            "parameters": {
                "type": "object",
                "properties": {
                    "folder_path": {"type": "string", "description": "Full path to the directory"},
                },
                "required": ["folder_path"],
            },
        },
    },
]

AVAILABLE_TOOLS = {
    "tool_get_activity_stats": tool_get_activity_stats,
    "tool_read_file_snippet": tool_read_file_snippet,
    "tool_list_folder": tool_list_folder,
}


def offline_report_body(day: str) -> str:
    """Plain summary built with SQL, used when no AI model is available."""
    q = lambda sql: store.run(sql, (day,))
    risk = ", ".join(f"{r['risk_level']}: {r['n']}" for r in q("SELECT risk_level, COUNT(*) n FROM events WHERE day=? GROUP BY risk_level ORDER BY n DESC")) or "none"
    out = ["## 1. Overview", f"- Events by risk level: {risk}", "", "## 2. Flagged items"]
    flagged = q("SELECT time, filename, folder, reasons FROM events WHERE day=? AND risk_level IN ('HIGH','MEDIUM') ORDER BY time LIMIT 25")
    out += [f"- {r['time']} **{r['filename']}** in `{r['folder']}`: {', '.join(json.loads(r['reasons'] or '[]')) or 'warning signs'}" for r in flagged] or ["- Nothing flagged."]
    out += ["", "## 3. Busiest folders"]
    out += [f"- `{r['folder']}`: {r['n']} events" for r in q("SELECT folder, COUNT(*) n FROM events WHERE day=? GROUP BY folder ORDER BY n DESC LIMIT 8")]
    out += ["", "## 4. Activity types"]
    out += [f"- {r['action']}: {r['n']}" for r in q("SELECT action, COUNT(*) n FROM events WHERE day=? GROUP BY action ORDER BY n DESC")]
    return "\n".join(out)


def run_agentic_report():
    today = datetime.now().strftime("%Y-%m-%d")

    if store.count_day() == 0:
        write_status_log("No events logged today; skipping AI report.")
        return

    lines = [json.dumps(e) for e in store.events_for_day(today)]

    if not lines:
        write_status_log("Log file is empty; skipping AI report.")
        return

    recent_events = "\n".join(lines[-200:])

    messages = [
        {
            "role": "system",
            "content": (
                "You are a local PC activity and security-triage agent. Use your tools to review activity stats, "
                "hidden files, companion/bundled files, download/move origins, and suspicious/high-risk items. "
                "Write a structured Markdown report containing: "
                "1) Executive Summary, "
                "2) Hidden, Bundled & Suspicious / Potentially Dangerous Files (note whether items were downloaded or moved, whether they arrived alone or with other files, any malware/virus/worm/ransomware heuristic tags, and safe removal/verification warnings), "
                "3) Activity by Folder/Area, and "
                "4) Notable Additions & Deletions. "
                "Output the complete Markdown report directly as your final message."
            ),
        },
        {
            "role": "user",
            "content": (
                f"Generate the daily PC report for {today}. "
                f"Total events today: {len(lines)}.\n\nRecent events (JSONL):\n{recent_events}"
            ),
        },
    ]

    write_status_log(f"Running AI agentic report with {MODEL_NAME}...")
    final_report_body = ""

    try:
        for step in range(4 if (ollama and CONFIG.get("ai_enabled", True)) else 0):
            resp = ollama.chat(
                model=MODEL_NAME,
                messages=messages,
                tools=TOOLS_SPEC,
                think=False,
            )
            msg = resp["message"]
            messages.append(msg)

            tool_calls = msg.get("tool_calls") or []
            if not tool_calls:
                final_report_body = msg.get("content", "").strip()
                break

            for call in tool_calls:
                fn_name = call["function"]["name"]
                fn_args = call["function"].get("arguments") or {}
                if isinstance(fn_args, str):
                    try:
                        fn_args = json.loads(fn_args)
                    except json.JSONDecodeError:
                        fn_args = {}

                write_status_log(f"Tool call: {fn_name}({fn_args})")
                func = AVAILABLE_TOOLS.get(fn_name)
                result = func(**fn_args) if func else json.dumps({"error": f"Unknown tool: {fn_name}"})

                messages.append({
                    "role": "tool",
                    "tool_name": fn_name,
                    "content": result,
                })
    except Exception as e:
        write_status_log(f"AI unavailable, writing a plain report instead: {e}")
        final_report_body = ""

    ai_used = bool(final_report_body)
    if not ai_used:
        final_report_body = offline_report_body(today)

    report_path = os.path.join(REPORT_FOLDER, f"Daily_Activity_Report_{today}.md")
    header = (
        f"# Daily PC Activity & Security Triage Report — {today}\n"
        f"- **Generated at:** {datetime.now().strftime('%H:%M:%S')}\n"
        f"- **Written by:** {'`' + MODEL_NAME + '`' if ai_used else 'built-in summary (no AI model)'}\n"
        f"- **Total events logged:** {len(lines)}\n\n"
        f"---\n\n"
    )

    with open(report_path, "w", encoding="utf-8") as out:
        out.write(header + final_report_body + "\n")

    write_status_log(f"AI Report written to: {report_path}")


def background_loops():
    global last_report_date
    last_snapshot_ts = 0.0
    while True:
        now = datetime.now()
        today = now.strftime("%Y-%m-%d")

        if time.time() - last_snapshot_ts >= LIVE_SNAPSHOT_INTERVAL:
            write_live_daily_snapshot()
            last_snapshot_ts = time.time()

        if now.strftime("%H:%M") == REPORT_TIME and last_report_date != today:
            write_live_daily_snapshot()
            run_agentic_report()
            last_report_date = today

        time.sleep(20)


if __name__ == "__main__":
    if not acquire_single_instance_lock():
        write_status_log("Another instance of agent.py is already running. Exiting duplicate.")
        sys.exit(0)

    observer = Observer()
    handler = DeviceMonitorHandler()

    active_paths = []
    for path in WATCH_PATHS:
        if os.path.exists(path):
            observer.schedule(handler, path, recursive=True)
            active_paths.append(path)

    observer.start()
    threading.Thread(target=background_loops, daemon=True).start()

    write_status_log(f"Background monitoring active on: {', '.join(active_paths) if active_paths else 'NONE'}")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        write_status_log("Stopping monitor and generating final report...")
        observer.stop()
        write_live_daily_snapshot()
        run_agentic_report()

    observer.join()