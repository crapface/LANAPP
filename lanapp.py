#!/usr/bin/env python3
"""
LanApp v1.0.0 -- single-file LAN inventory & scanner
Run:     sudo python3 lanapp.py
Open:    http://127.0.0.1:8765/
Data:    ./lanapp_data/lanapp.db
Log:     ./lanapp_data/lanapp.log

Stdlib only. Uses external `nmap` and `tailscale` binaries if present.
Linux amd64 / arm64 / armv7.
"""
import os, sys, json, time, sqlite3, socket, subprocess, threading, ipaddress, re, random, secrets, smtplib, ssl, shutil
import xml.etree.ElementTree as ET
import urllib.request, urllib.error, urllib.parse
import shlex
from email.message import EmailMessage
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor

VERSION = "1.9.0"
PORT = int(os.environ.get("LANAPP_PORT", "8765"))
HOST = os.environ.get("LANAPP_HOST", "0.0.0.0")  # bind all by default; override w/ env
HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "lanapp_data")
DB_PATH = os.path.join(DATA_DIR, "lanapp.db")
LOG_PATH = os.path.join(DATA_DIR, "lanapp.log")
LIGHT_PORTS = ("22,53,80,139,443,445,515,631,3306,3389,5060,5432,5900,6443,"
               "8080,8081,8443,9100,11434,18789,32400")
RETAIN_DAYS = 120

# Built-in port descriptions — fallback when no Ollama/OpenClaw is configured.
# AI lookup fills in anything not in here.
KNOWN_PORTS = {
    22:    ("SSH", "Encrypted remote shell (OpenSSH). Default for sysadmin access and SFTP."),
    53:    ("DNS", "Domain Name System. Resolves hostnames; UDP+TCP. Pi-hole, Unbound, BIND, systemd-resolved."),
    80:    ("HTTP", "Plain-text web. Usually redirects to 443. Apache, nginx, IIS, Caddy."),
    139:   ("NetBIOS-SSN", "Legacy Windows file/printer sharing over NetBIOS. SMBv1 era."),
    443:   ("HTTPS", "TLS-wrapped HTTP. Default for almost every modern web service."),
    445:   ("SMB", "Modern Windows/Samba file sharing. SMB2/SMB3."),
    515:   ("LPR/LPD", "Legacy Unix line-printer protocol."),
    631:   ("IPP/CUPS", "Internet Printing Protocol — CUPS web UI and print queue."),
    3306:  ("MySQL", "MySQL / MariaDB database server."),
    3389:  ("RDP", "Microsoft Remote Desktop Protocol. Windows remote console."),
    5060:  ("SIP", "VoIP signalling. Asterisk, FreePBX, IP phones."),
    5432:  ("PostgreSQL", "PostgreSQL database server."),
    5900:  ("VNC", "Virtual Network Computing screen sharing."),
    6443:  ("kube-apiserver", "Kubernetes API server (TLS)."),
    8080:  ("HTTP-alt / Open WebUI", "Common HTTP alt port. Open WebUI (Ollama frontend), Tomcat, proxies."),
    8081:  ("HTTP-alt / llama-server", "Alternate HTTP port commonly used by reverse proxies or llama.cpp servers."),
    8443:  ("HTTPS-alt", "TLS web service on non-standard port. Plex, admin UIs, reverse proxies."),
    9100:  ("JetDirect", "HP-style raw printer port. Most network printers listen here."),
    11434: ("Ollama", "Ollama LLM server REST API. Endpoints: /api/tags, /api/generate, /api/chat."),
    18789: ("OpenClaw", "OpenClaw local AI agent gateway."),
    32400: ("Plex", "Plex Media Server HTTP API and web UI."),
}

# ----------------------------------------------------------------- logging --
def log(msg):
    line = f"[{datetime.now().isoformat(timespec='seconds')}] {msg}"
    print(line, flush=True)
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(LOG_PATH, "a") as f: f.write(line + "\n")
    except Exception:
        pass

# ---------------------------------------------------------------------- DB --
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT, finished_at TEXT,
  cidr TEXT, gateway TEXT, iface TEXT,
  host_count INTEGER);
CREATE TABLE IF NOT EXISTS hosts(
  mac TEXT PRIMARY KEY,
  first_seen TEXT, last_seen TEXT,
  vendor TEXT, device_type TEXT,
  notes TEXT,
  label TEXT);
CREATE TABLE IF NOT EXISTS observations(
  scan_id INTEGER, mac TEXT, ip TEXT, hostname TEXT, rtt_ms REAL,
  PRIMARY KEY(scan_id, mac));
CREATE TABLE IF NOT EXISTS ports(
  mac TEXT, port INTEGER, proto TEXT,
  service TEXT, product TEXT, version TEXT, banner TEXT,
  last_seen TEXT,
  PRIMARY KEY(mac, port, proto));
CREATE TABLE IF NOT EXISTS tailscale_peers(
  tailscale_ip TEXT PRIMARY KEY,
  hostname TEXT, os TEXT, online INTEGER, last_seen TEXT,
  matched_mac TEXT,
  dns_name TEXT, key_expiry TEXT, created TEXT,
  allowed_ips TEXT, tags TEXT, exit_node INTEGER DEFAULT 0,
  relay TEXT, user_id TEXT, active INTEGER DEFAULT 0,
  tailscale_version TEXT, ports_json TEXT);
CREATE TABLE IF NOT EXISTS settings(
  key TEXT PRIMARY KEY,
  value TEXT);
CREATE TABLE IF NOT EXISTS port_ai_cache(
  port INTEGER PRIMARY KEY,
  description TEXT,
  source TEXT,
  fetched_at TEXT);
CREATE TABLE IF NOT EXISTS profiles(
  mac TEXT PRIMARY KEY,
  board TEXT,
  cpu TEXT,
  cores INTEGER,
  cpu_mhz INTEGER,
  arch TEXT,
  ram_mb INTEGER,
  storage TEXT,
  gpu TEXT,
  os TEXT,
  kernel TEXT,
  role TEXT,
  notes TEXT,
  source TEXT,
  confidence TEXT,
  updated_at TEXT);
CREATE INDEX IF NOT EXISTS idx_obs_mac ON observations(mac);
CREATE INDEX IF NOT EXISTS idx_obs_scan ON observations(scan_id);
"""

# ----- settings helpers (key/value in DB) ---------------------------------
def settings_get(key, default=None):
    with db() as c:
        r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        if not r: return default
        try: return json.loads(r["value"])
        except Exception: return r["value"]

def settings_set(key, value):
    with db() as c:
        c.execute("INSERT INTO settings(key,value) VALUES(?,?) "
                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (key, json.dumps(value)))

# Default endpoint shape:
# {"name":"Local Ollama","url":"http://192.168.1.50:11434",
#  "kind":"ollama","model":"llama3.1:8b","enabled":true,"default":false}
def get_endpoints():
    return settings_get("ai_endpoints", []) or []

def set_endpoints(eps):
    settings_set("ai_endpoints", eps)

def get_retention():
    r = settings_get("retention", {}) or {}
    def _clamp(val, default, lo=1, hi=3650):
        try: return max(lo, min(hi, int(val)))
        except Exception: return default
    return {
        "scan_days": _clamp(r.get("scan_days"), RETAIN_DAYS),
        "obs_days": _clamp(r.get("obs_days"), OBS_RETENTION_DAYS),
        "stale_days": _clamp(r.get("stale_days"), STALE_AFTER_DAYS),
    }

def set_retention(patch):
    cur = get_retention()
    if isinstance(patch, dict):
        for k in ("scan_days", "obs_days", "stale_days"):
            if k in patch and patch[k] is not None:
                try:
                    cur[k] = max(1, min(3650, int(patch[k])))
                except Exception:
                    pass
    settings_set("retention", cur)
    return cur

def _migrate_tags(c):
    """Add human-authored identity, role override, trust, and Sentinel alerts. Idempotent."""
    cols = {r[1] for r in c.execute("PRAGMA table_info(hosts)")}
    if "label" not in cols:
        c.execute("ALTER TABLE hosts ADD COLUMN label TEXT")
    if "device_type_override" not in cols:
        c.execute("ALTER TABLE hosts ADD COLUMN device_type_override TEXT")
    if "trusted" not in cols:
        c.execute("ALTER TABLE hosts ADD COLUMN trusted INTEGER DEFAULT 0")
    c.execute("""CREATE TABLE IF NOT EXISTS tags(
                    mac TEXT NOT NULL,
                    tag TEXT NOT NULL,
                    PRIMARY KEY(mac, tag),
                    FOREIGN KEY(mac) REFERENCES hosts(mac) ON DELETE CASCADE)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_tags_tag ON tags(tag)")
    c.execute("""CREATE TABLE IF NOT EXISTS alerts(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    mac TEXT,
                    ip TEXT,
                    summary TEXT NOT NULL,
                    details TEXT,
                    acknowledged INTEGER DEFAULT 0)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ack ON alerts(acknowledged, ts)")


def get_tags(mac):
    with db() as c:
        return [r[0] for r in c.execute(
            "SELECT tag FROM tags WHERE mac=? ORDER BY tag", (mac,))]


VALID_ROLES = {
    "router", "server", "ollama", "openclaw", "pi", "ap",
    "printer", "voip", "phone", "iot", "media", "device", "unknown",
}

def _infer_smart_type(vendor, hostname, label, current_type):
    """Upgrade 'unknown' hosts into 'iot' or 'media' when vendor/name clearly matches."""
    if current_type and current_type != "unknown":
        return current_type
    hay = f"{vendor or ''} {hostname or ''} {label or ''}".lower()
    if any(k in hay for k in (
        "fire tv", "kodi", "roku", "apple tv", "sonos", "sony interactive",
        "playstation", "nintendo", "xbox", "chromecast", "shield", "vizio",
        "bose", "denon", "marantz", "plex", "media"
    )):
        return "media"
    if any(k in hay for k in (
        "tuya", "espressif", "resideo", "abode", "sichuan ai-link", "tesla",
        "elegoo", "fn-link", "centauri", "3d-printer", "shelly", "philips",
        "ring ", "nest", "wyze", "ecobee", "sonoff", "aqara", "lutron",
        "chamberlain", "irobot", "dyson", "smart", "esp32", "esp8266", "iot"
    )):
        return "iot"
    return current_type or "unknown"


def set_label(mac=None, ip=None, label=None, tags=None, device_type=None, trusted=None):
    """Set a host's human label, tags, manual device_type override, and/or trusted flag."""
    with db() as c:
        mac = _resolve_mac(c, mac, ip)
        if not mac:
            return None
        exists = c.execute("SELECT 1 FROM hosts WHERE mac=?", (mac,)).fetchone()
        if not exists:
            c.execute("INSERT INTO hosts(mac, first_seen, last_seen, vendor,"
                      " device_type, notes, label) VALUES(?,?,?,?,?,?,?)",
                      (mac, now_iso(), now_iso(), "", "unknown", "", (label or "").strip()))
        if label is not None:
            c.execute("UPDATE hosts SET label=? WHERE mac=?", (label.strip(), mac))
        if device_type is not None:
            dt = device_type.strip().lower()
            if dt == "" or dt == "auto":
                c.execute("UPDATE hosts SET device_type_override='' WHERE mac=?", (mac,))
            elif dt in VALID_ROLES:
                c.execute("UPDATE hosts SET device_type=?, device_type_override=? WHERE mac=?",
                          (dt, dt, mac))
        if trusted is not None:
            c.execute("UPDATE hosts SET trusted=? WHERE mac=?", (1 if trusted else 0, mac))
        if isinstance(tags, list):
            c.execute("DELETE FROM tags WHERE mac=?", (mac,))
            for t in sorted({(x or "").strip().lower() for x in tags if (x or "").strip()}):
                c.execute("INSERT OR IGNORE INTO tags(mac,tag) VALUES(?,?)", (mac, t))
        row = c.execute("SELECT * FROM hosts WHERE mac=?", (mac,)).fetchone()
        if not row:
            return None
        out = dict(row)
        out["trusted"] = bool(out.get("trusted"))
        out["tags"] = [r[0] for r in c.execute(
            "SELECT tag FROM tags WHERE mac=? ORDER BY tag", (mac,))]
        return out


def _resolve_mac(c, mac=None, ip=None):
    if mac:
        return mac.strip().upper()
    if ip:
        r = c.execute("SELECT mac FROM observations WHERE ip=? "
                      "ORDER BY scan_id DESC LIMIT 1", (ip.strip(),)).fetchone()
        return r[0] if r else None
    return None


# ------------------------------------------------- hardware profiles --------
# Two-tier: MAC/OUI inference is instant and always available; a direct scan
# (SSH probe) upgrades it to measured facts with source="scan".

PROFILE_FIELDS = ("board", "cpu", "cores", "cpu_mhz", "arch", "ram_mb",
                  "storage", "gpu", "os", "kernel", "role", "notes",
                  "source", "confidence")

# OUI/vendor substring -> (role guess, confidence)
OUI_HINTS = [
    ("raspberry pi",    "sbc",            "medium"),
    ("proxmox",         "virtual-machine", "high"),
    ("tuya",            "smart-device",   "medium"),
    ("espressif",       "microcontroller", "medium"),
    ("resideo",         "thermostat",     "medium"),
    ("amazon",          "smart-speaker",  "low"),
    ("samsung",         "appliance",      "low"),
    ("cisco-linksys",   "voip-adapter",   "medium"),
    ("hewlett packard", "server",         "low"),
    ("micro-star",      "workstation",    "medium"),
    ("hon hai",         "embedded",       "low"),
]


def profile_infer(host):
    """Tier 1: build a profile from what the inventory already knows (OUI,
    ports, device_type). Never invents measured hardware it cannot see."""
    vendor = (host.get("vendor") or "")
    v = vendor.lower()
    mac = (host.get("mac") or "").upper()
    dtype = host.get("device_type") or "unknown"
    ports = {p.get("port") for p in (host.get("ports") or [])}
    p = {k: None for k in PROFILE_FIELDS}
    p["source"] = "oui"
    p["confidence"] = "low"
    p["board"] = vendor or None
    for token, role, conf in OUI_HINTS:
        if token in v:
            p["role"] = role
            p["confidence"] = conf
            break
    if not p["role"]:
        p["role"] = {"router": "router", "server": "server", "pi": "sbc",
                     "printer": "printer", "voip": "voip-adapter",
                     "ap": "access-point", "phone": "phone",
                     "ollama": "ai-host", "openclaw": "ai-host",
                     }.get(dtype, dtype)
    # ports say more about the role than the OUI does
    if 11434 in ports:
        p["role"] = "ai-host"
        p["gpu"] = "GPU-backed (ollama)"
    if 8006 in ports:
        p["role"] = "hypervisor"
        p["confidence"] = "high"
        p["board"] = p["board"] or "Proxmox VE"
    if ports & {22, 80, 443} and p["role"] in (None, "unknown", "device"):
        p["role"] = "linux-server"
    if not mac or mac.startswith("NOMAC-") or is_random_mac(mac):
        p["confidence"] = "low"
        p["notes"] = "randomized/unavailable MAC - OUI inference unreliable"
    return p


# These run ON the target over SSH, so the results are measured, not guessed.
SSH_PROBE_CMDS = {
    "board":   "cat /proc/device-tree/model 2>/dev/null || "
               "cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null || "
               "cat /sys/devices/virtual/dmi/id/board_name 2>/dev/null",
    "cpu":     "grep -m1 -E 'model name|^Processor' /proc/cpuinfo | cut -d: -f2-",
    "cores":   "nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo",
    "cpu_mhz": "grep -m1 '^CPU max MHz' /proc/cpuinfo | awk '{printf \"%d\",$4}'; "
               "awk -F: '/cpu MHz/{printf \"%d\",$2}' /proc/cpuinfo | head -1",
    "arch":    "uname -m",
    "ram_mb":  "awk '/MemTotal/{print int($2/1024)}' /proc/meminfo",
    "storage": "df -h / | awk 'NR==2{print $2\" total, \"$4\" free\"}'",
    "gpu":     "lspci 2>/dev/null | grep -iE 'vga|3d|display' | cut -d: -f3- | head -1",
    "os":      "grep -m1 PRETTY_NAME /etc/os-release | cut -d= -f2- | tr -d '\"'",
    "kernel":  "uname -r",
}


def _to_int(s):
    try:
        digits = re.findall(r"\d+", str(s or ""))
        return int(digits[0]) if digits else None
    except Exception:
        return None


def _ssh_probe(ip, user, timeout=10):
    """Run SSH_PROBE_CMDS on ip as user. Returns dict of measured strings."""
    script = "; ".join(f"echo '@@ {k}'; {v}" for k, v in SSH_PROBE_CMDS.items())
    base = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", f"ConnectTimeout={max(3, min(timeout, 8))}",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
    try:
        r = subprocess.run(base + [f"{user}@{ip}", script],
                           capture_output=True, text=True, timeout=timeout + 8)
        out, cur = {}, None
        for line in (r.stdout or "").splitlines():
            if line.startswith("@@ "):
                cur = line[3:].strip()
                out.setdefault(cur, "")
            elif cur:
                out[cur] = (out.get(cur, "") + " " + line.strip()).strip()
        out = {k: v.strip() for k, v in out.items() if v.strip()}
        if not out:
            log(f"ssh probe {user}@{ip}: rc={r.returncode} "
                f"err={(r.stderr or '')[:120]}")
            return None
        return out
    except Exception as e:
        log(f"ssh probe {user}@{ip}: {e}")
        return None


def profile_from_scan(raw):
    """Tier 2: turn an SSH probe result into a measured profile."""
    board = (raw.get("board") or "").replace("\x00", " ").strip()
    cpu = (raw.get("cpu") or "").strip()
    mhz = _to_int(raw.get("cpu_mhz"))
    p = {
        "board": board or None,
        "cpu": cpu or None,
        "cores": _to_int(raw.get("cores")),
        "cpu_mhz": mhz,
        "arch": (raw.get("arch") or "").strip() or None,
        "ram_mb": _to_int(raw.get("ram_mb")),
        "storage": (raw.get("storage") or "").strip() or None,
        "gpu": (raw.get("gpu") or "").strip() or None,
        "os": (raw.get("os") or "").strip() or None,
        "kernel": (raw.get("kernel") or "").strip() or None,
        "role": None, "notes": None,
        "source": "scan",
        "confidence": "high",
    }
    b, cpu_l, os_l = (board or "").lower(), (cpu or "").lower(), (p["os"] or "").lower()
    if "raspberry pi" in b or "bcm2" in cpu_l or "armv6" in cpu_l:
        p["role"] = "sbc"
    elif "proxmox" in os_l:
        p["role"] = "hypervisor"
    elif p["cores"] and p["cores"] >= 8:
        p["role"] = "server"
    else:
        p["role"] = "linux-server"
    notes = []
    if "arm" in (p["arch"] or "").lower():
        notes.append(f"{p['arch']} ARM platform")
    if "buster" in os_l or "stretch" in os_l or "jessie" in os_l:
        notes.append("EOL OS - no upstream security updates")
    if p["ram_mb"] and p["ram_mb"] < 512:
        notes.append(f"{p['ram_mb']} MB RAM - very constrained")
    p["notes"] = "; ".join(notes) or None
    return p


def profile_merge(base, over):
    """Layer a measured profile over an inferred one. Measured wins, inferred
    fills gaps. Returns (merged, [changed fields])."""
    out = dict(base or {})
    changed = []
    for k in PROFILE_FIELDS:
        v = (over or {}).get(k)
        if v in (None, "", []):
            continue
        if out.get(k) != v:
            changed.append(k)
            out[k] = v
    return out, changed


def profile_get(c, mac):
    row = c.execute("SELECT * FROM profiles WHERE mac=?", (mac,)).fetchone()
    return dict(row) if row else None


def profile_save(c, mac, prof):
    cols = ["mac"] + list(PROFILE_FIELDS) + ["updated_at"]
    vals = [mac] + [prof.get(k) for k in PROFILE_FIELDS] + [now_iso()]
    upd = ",".join(f"{k}=excluded.{k}" for k in list(PROFILE_FIELDS) + ["updated_at"])
    c.execute(f"INSERT INTO profiles({','.join(cols)}) VALUES({','.join('?'*len(cols))}) "
              f"ON CONFLICT(mac) DO UPDATE SET {upd}", vals)


# ----------------------------------------------------------------- OUI lookup --
_OUI = None
_OUI_LONG = {}
_OUI_SRC = ""


def _load_oui_tsv(path):
    """Flat <PREFIX>\t<VENDOR> table produced by ieee-oui-refresh.py."""
    out = {}
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            pfx, _, ven = line.partition("\t")
            pfx = pfx.strip().upper()
            ven = ven.strip()
            if len(pfx) in (6, 7, 9) and ven:
                out[pfx] = ven
    return out


def load_oui():
    """Vendor table. Prefers the IEEE-current table maintained by
    ieee-oui-refresh.py; falls back to whatever the OS packages ship."""
    global _OUI, _OUI_LONG, _OUI_SRC
    if _OUI is not None:
        return _OUI
    _OUI, _OUI_LONG, _OUI_SRC = {}, {}, ""
    fresh = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "lanapp_data", "oui.tsv")
    if os.path.exists(fresh):
        try:
            tab = _load_oui_tsv(fresh)
            if len(tab) >= 40000:
                _OUI = {k: v for k, v in tab.items() if len(k) == 6}
                _OUI_LONG = {k: v for k, v in tab.items() if len(k) > 6}
                _OUI_SRC = fresh
                age = (time.time() - os.path.getmtime(fresh)) / 86400.0
                log(f"OUI: {len(_OUI)} MA-L + {len(_OUI_LONG)} MA-M/MA-S prefixes "
                    f"from {fresh} ({age:.1f}d old)")
                if age > 120:
                    log(f"OUI: table {age:.0f} days old -- run ieee-oui-refresh.py")
                return _OUI
            log(f"OUI: {fresh} only {len(tab)} entries, ignoring")
        except Exception as e:
            log(f"OUI load failed for {fresh}: {e}")
    for path in ("/usr/share/nmap/nmap-mac-prefixes",
                 "/var/lib/ieee-data/oui.txt",
                 "/usr/share/wireshark/manuf"):
        if not os.path.exists(path):
            continue
        try:
            with open(path, errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    m = re.match(r"^([0-9A-Fa-f:.-]+)\s+(.+)$", line)
                    if not m:
                        continue
                    raw = re.sub(r"[^0-9A-Fa-f]", "", m.group(1)).upper()
                    if len(raw) >= 6:
                        _OUI[raw[:6]] = m.group(2).split("#")[0].strip()
            _OUI_SRC = path
            log(f"OUI: FALLBACK {len(_OUI)} prefixes from {path} -- stale, "
                "run ieee-oui-refresh.py")
            break
        except Exception as e:
            log(f"OUI load failed for {path}: {e}")
    if not _OUI:
        log("OUI: no source file found; vendor lookup disabled")
    return _OUI


def mac_lookup(mac, vendor=None):
    """Resolve what a MAC is. Local OUI table answers when the prefix is known;
    AI is consulted ONLY when the prefix is unknown or the MAC is randomized,
    because there is nothing authoritative to look up in those cases."""
    mac = (mac or "").strip().upper()
    out = {"mac": mac, "prefix": "", "vendor": vendor or "", "source": "unknown",
           "randomized": is_random_mac(mac), "note": ""}
    if not mac or mac.startswith("NOMAC-"):
        out["source"] = "none"
        out["note"] = "no MAC learned (host never answered ARP)"
        return out
    digits = re.sub(r"[^0-9A-F]", "", mac)[:6]
    out["prefix"] = digits
    if len(digits) < 6:
        out["source"] = "none"
        out["note"] = "malformed MAC"
        return out
    # 36-bit then 28-bit assignments take precedence over the 24-bit block,
    # since a MA-S/MA-M holder is more specific than whoever owns the MA-L.
    full = re.sub(r"[^0-9A-F]", "", mac)
    load_oui()
    local_vendor = ""
    for plen in (9, 7, 6):
        if len(full) >= plen and full[:plen] in _OUI_LONG:
            local_vendor = _OUI_LONG[full[:plen]]
            break
        if plen == 6:
            local_vendor = _OUI.get(full[:6], "")
    if local_vendor:
        out["vendor"] = local_vendor
        out["source"] = "oui"
        return out
    if out["randomized"]:
        out["source"] = "randomized"
        out["note"] = ("locally-administered (bit 0x02) - privacy MAC or "
                       "hypervisor-assigned prefix; not a registered hardware OUI, "
                       "so identity is not stable across vendors")
        return out
    # globally-unique prefix that no registry has -> ask AI, as an explicit guess
    try:
        txt, src = ai_chat(
            f"MAC OUI {digits[:2]}:{digits[2:4]}:{digits[4:6]}. Answer FIRST, no reasoning. "
            "Line 1: VENDOR=<company, or unknown if you are not sure>. "
            "Line 2: NOTE=<max 10 words about what device type usually uses it>.",
            max_tokens=400)
        if txt:
            # stop at the first line that names a vendor; never echo the template
            v = ""
            for line in txt.splitlines():
                m = re.match(r"\s*[*-]?\s*VENDOR\s*[:=]\s*(.+)", line, re.I)
                if m:
                    v = m.group(1).strip().strip(".").strip()
                    break
            bad = (not v or "<" in v or ">" in v or "=" in v or
                   v.lower() in ("vendor name", "vendor", "unregistered",
                                 "unassigned", "none", "unknown", "n/a"))
            if not bad:
                out["vendor"] = v[:60]
                out["source"] = "ai"
            else:
                out["source"] = "unknown"
            m2 = re.search(r"NOTE\s*[:=]\s*([^\n<]+)", txt, re.I)
            if m2 and m2.group(1).strip():
                out["note"] = m2.group(1).strip().strip("*").strip()[:160]
            if out["source"] != "ai" and not out["note"]:
                out["note"] = "prefix not in any local OUI table; no confident vendor match"
            out["ai_source"] = src
            return out
        out["source"] = "unknown"
        out["note"] = f"prefix not in any local OUI table; ai unavailable ({src})"
    except Exception as e:
        out["source"] = "unknown"
        out["note"] = f"prefix not in any local OUI table; ai error: {e}"
    return out


def profiles_payload():
    """Profile section feed: every host in the latest payload plus its profile,
    keyword-friendly so the AI/ask section can reason over it."""
    data = latest_payload()
    hosts = data.get("hosts") or []
    rows = []
    for h in hosts:
        p = h.get("profile") or {}
        rows.append({
            "mac": h.get("mac"), "ip": h.get("ip"),
            "hostname": h.get("hostname") or "", "label": h.get("label") or "",
            "vendor": h.get("vendor") or "", "device_type": h.get("device_type"),
            "tags": h.get("tags") or [], "health": h.get("health"),
            "profile": {k: p.get(k) for k in PROFILE_FIELDS if p.get(k)},
        })
    measured = [r for r in rows if (r["profile"].get("source") or "").startswith("scan")]
    return {"scan": data.get("scan"), "count": len(rows),
            "measured_count": len(measured),
            "profiles": rows}


def default_endpoint():
    eps = get_endpoints()
    for e in eps:
        if e.get("default") and e.get("enabled", True): return e
    for e in eps:
        if e.get("enabled", True): return e
    return None

def db():
    os.makedirs(DATA_DIR, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    try:
        _migrate_tags(c)
    except Exception:
        pass
    c.executescript(SCHEMA)
    return c

def purge_old():
    ret = get_retention()
    scan_days = ret["scan_days"]
    cutoff = (datetime.now() - timedelta(days=scan_days)).isoformat()
    with db() as c:
        c.execute("DELETE FROM observations WHERE scan_id IN "
                  "(SELECT id FROM scans WHERE started_at < ?)", (cutoff,))
        c.execute("DELETE FROM scans WHERE started_at < ?", (cutoff,))
    log(f"purged scans older than {scan_days}d")

# ------------------------------------------------------------ LAN detection --
def migrate_schema():
    """Add columns to tailscale_peers if this is an older DB."""
    try:
        with db() as c:
            existing = [row[1] for row in c.execute("PRAGMA table_info(tailscale_peers)").fetchall()]
            cols = {
                "dns_name": "TEXT", "key_expiry": "TEXT", "created": "TEXT",
                "allowed_ips": "TEXT", "tags": "TEXT", "exit_node": "INTEGER DEFAULT 0",
                "relay": "TEXT", "user_id": "TEXT", "active": "INTEGER DEFAULT 0",
                "tailscale_version": "TEXT", "cur_addr": "TEXT", "advertised_routes": "TEXT",
                "ports_json": "TEXT",
            }
            for col, typ in cols.items():
                if col not in existing:
                    c.execute(f"ALTER TABLE tailscale_peers ADD COLUMN {col} {typ}")
            log("schema migrated" if any(c not in existing for c in cols) else "schema current")
    except Exception as e:
        log("schema migration: " + str(e))


def detect_lan():
    info = {"iface": None, "cidr": None, "gateway": None,
            "local_ip": None, "local_mac": None,
            "hostname": socket.gethostname(),
            "tailscale_ip": None, "tailscale_iface": None,
            "location": settings_get("location", ""),
            "isp": settings_get("isp", "")}
    try:
        r = subprocess.run(["ip", "route", "show", "default"],
                           capture_output=True, text=True, timeout=3)
        m = re.search(r"default via (\S+) dev (\S+)", r.stdout)
        if m:
            info["gateway"], info["iface"] = m.group(1), m.group(2)
    except Exception as e:
        log(f"ip route failed: {e}")
    if info["iface"]:
        try:
            r = subprocess.run(["ip", "-o", "-f", "inet", "addr", "show", info["iface"]],
                               capture_output=True, text=True, timeout=3)
            m = re.search(r"inet (\S+)", r.stdout)
            if m:
                info["local_ip"] = m.group(1).split("/")[0]
                info["cidr"] = str(ipaddress.ip_interface(m.group(1)).network)
        except Exception as e:
            log(f"ip addr failed: {e}")
        try:
            with open(f"/sys/class/net/{info['iface']}/address") as f:
                info["local_mac"] = f.read().strip().upper()
        except Exception:
            pass
    # tailscale iface
    try:
        r = subprocess.run(["ip", "-o", "-f", "inet", "addr", "show", "tailscale0"],
                           capture_output=True, text=True, timeout=2)
        m = re.search(r"inet (\S+)", r.stdout)
        if m:
            info["tailscale_ip"] = m.group(1).split("/")[0]
            info["tailscale_iface"] = "tailscale0"
    except Exception:
        pass
    # Optional location/ISP metadata from environment (e.g. LANAPP_LOCATION="Home Lab")
    if os.environ.get("LANAPP_LOCATION"):
        info["location"] = os.environ["LANAPP_LOCATION"]
    if os.environ.get("LANAPP_ISP"):
        info["isp"] = os.environ["LANAPP_ISP"]
    return info

def vendor_of(mac):
    """24-bit, then 28-bit, then 36-bit IEEE assignment. MUST match mac_lookup()
    or the scan stores an empty vendor while the lookup endpoint answers fine."""
    if not mac:
        return ""
    full = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(full) < 6:
        return ""
    load_oui()
    for plen in (9, 7, 6):
        if len(full) >= plen and full[:plen] in _OUI_LONG:
            return _OUI_LONG[full[:plen]]
        if plen == 6:
            return _OUI.get(full[:6], "")
    return ""

# -------------------------------------------------------------- nmap helper --
NMAP = None
TAILSCALE_BIN = None
def check_tools():
    global NMAP, TAILSCALE_BIN
    try:
        r = subprocess.run(["nmap", "--version"], capture_output=True, text=True, timeout=3)
        if r.returncode == 0:
            NMAP = "nmap"
            log("nmap: " + r.stdout.splitlines()[0])
    except FileNotFoundError:
        log("WARNING: nmap not found in PATH -- install nmap for full functionality")
    try:
        r = subprocess.run(["tailscale", "version"], capture_output=True, text=True, timeout=3)
        if r.returncode == 0:
            TAILSCALE_BIN = "tailscale"
            log("tailscale: " + r.stdout.splitlines()[0])
    except FileNotFoundError:
        log("tailscale not found (optional)")

# ---------------------------------------------------------------- discovery --
def _read_ip_neigh(net):
    """Return {ip: mac} for entries in OS arp cache that fall inside the subnet."""
    out = {}
    try:
        r = subprocess.run(["ip","neigh"], capture_output=True, text=True, timeout=5)
        for line in r.stdout.splitlines():
            m = re.match(r"(\S+)\s+dev\s+\S+\s+lladdr\s+(\S+)", line)
            if not m: continue
            ip, mac = m.group(1), m.group(2).upper()
            try:
                if ipaddress.ip_address(ip) in net:
                    out[ip] = mac
            except Exception: pass
    except Exception as e:
        log(f"ip neigh failed: {e}")
    return out

def _ping_sweep(net, workers=24, timeout_s=2):
    """Concurrent ICMP ping sweep with one retry. Lower workers + higher timeout
    avoids airtime collisions on busy wifi that drop legitimate replies."""
    responders = set()
    def ping_one(ip):
        for attempt in range(2):
            try:
                r = subprocess.run(["ping","-c","1","-W",str(timeout_s),str(ip)],
                                   capture_output=True, timeout=timeout_s+2)
                if r.returncode == 0:
                    responders.add(str(ip)); return
            except Exception: pass
    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(ping_one, list(net.hosts())))
    return responders


def mac_for_ip(ip):
    """Return the real MAC for an IP from the OS ARP cache, or "" if unknown.

    Force-included hosts (static pins, configured AI endpoints) previously
    appended with mac="" which made persistence synthesize a fake
    'NOMAC-<ip>' host. That created a phantom duplicate alongside the real
    entry and lost vendor/device-type. Resolve the real MAC here so a host
    that IS present in the ARP table keeps its true identity.
    """
    try:
        r = subprocess.run(["ip", "neigh", "show", str(ip)],
                           capture_output=True, text=True, timeout=3)
        m = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", r.stdout or "")
        return m.group(1).upper() if m else ""
    except Exception:
        return ""

def discover(cidr):
    """Return list of {ip, mac, rtt_ms} via three complementary methods.
       Phase A - nmap -sn -n  (ARP on LAN + ICMP echo + TCP SYN 443 + TCP ACK 80 + ICMP timestamp)
       Phase B - explicit ICMP ping sweep  (catches hosts behind L3, client isolation, ARP-blocked)
       Phase C - ip neigh enrichment       (fill MACs that populated after phase B)
    """
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except Exception as e:
        log(f"bad cidr {cidr}: {e}"); return []

    hosts = {}

    # ---- Phase A: nmap discovery with broad probe set ----
    if NMAP:
        # nmap -sn default already runs ARP + ICMP + TCP SYN 443 + TCP ACK 80 + ICMP TS
        # We add -PE (explicit ICMP echo) and -PA on more ports so hosts that
        # block ICMP echo but respond to TCP ACK still get discovered.
        # No --host-timeout: let nmap handle pacing.  --min-parallelism keeps it fast.
        args = [NMAP, "-sn", "-n",
                "-PE",
                "-PA22,80,443,11434,18789",
                "--min-parallelism", "64",
                "--max-retries", "2",
                cidr, "-oX", "-"]
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=240)
            root = ET.fromstring(r.stdout)
            for host in root.findall("host"):
                st = host.find("status")
                if st is not None and st.get("state") != "up": continue
                ip = mac = None
                for addr in host.findall("address"):
                    t = addr.get("addrtype")
                    if t == "ipv4": ip = addr.get("addr")
                    elif t == "mac": mac = addr.get("addr","").upper()
                if ip:
                    hosts[ip] = {"ip": ip, "mac": mac or "", "rtt_ms": 0.0}
            log(f"discover phase A (nmap -sn): {len(hosts)} hosts")
        except Exception as e:
            log(f"phase A nmap failed: {e}")

    # ---- Phase B: ICMP ping sweep catches L3-only responders ARP missed ----
    icmp_seen = _ping_sweep(net)
    new_from_icmp = icmp_seen - set(hosts.keys())
    for ip in new_from_icmp:
        hosts[ip] = {"ip": ip, "mac": "", "rtt_ms": 0.0, "_via": "icmp"}
    if new_from_icmp:
        log(f"discover phase B (ICMP): +{len(new_from_icmp)} hosts not seen by nmap: {sorted(new_from_icmp)}")

    # ---- Phase C: enrich MACs from arp cache (ping sweep above populated it) ----
    neigh = _read_ip_neigh(net)
    enriched = 0
    for ip, mac in neigh.items():
        if ip in hosts and not hosts[ip]["mac"]:
            hosts[ip]["mac"] = mac; enriched += 1
        elif ip not in hosts:
            hosts[ip] = {"ip": ip, "mac": mac, "rtt_ms": 0.0, "_via": "neigh"}
    if enriched:
        log(f"discover phase C: MAC enriched on {enriched} hosts from arp cache")

    return list(hosts.values())

def resolve_hostname(ip, timeout=0.4):
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(None)

def _parse_nmap_ports(xml_text):
    """Return {ip: [{port, proto, service, product, version}, ...]}"""
    out = {}
    try:
        root = ET.fromstring(xml_text)
    except Exception as e:
        log(f"nmap XML parse failed: {e}"); return out
    for host in root.findall("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None: continue
        ip = addr.get("addr")
        plist = []
        ports = host.find("ports")
        if ports is not None:
            for p in ports.findall("port"):
                st = p.find("state")
                if st is None or st.get("state") != "open": continue
                svc = p.find("service")
                plist.append({
                    "port": int(p.get("portid")),
                    "proto": p.get("protocol"),
                    "service": svc.get("name","") if svc is not None else "",
                    "product": svc.get("product","") if svc is not None else "",
                    "version": svc.get("version","") if svc is not None else "",
                })
        out[ip] = plist
    return out

def port_scan_light(ips):
    if not NMAP or not ips: return {}
    scan_type = "-sS" if os.geteuid() == 0 else "-sT"
    try:
        proc = subprocess.run(
            [NMAP, scan_type, "-Pn", "-n", "-T4", "--open",
             "-p", LIGHT_PORTS, "-sV", "--version-light",
             "--host-timeout", "30s", "--min-rate", "200",
             "-oX", "-"] + ips,
            capture_output=True, text=True, timeout=900)
        return _parse_nmap_ports(proc.stdout)
    except Exception as e:
        log(f"light port scan failed: {e}")
        return {}

def port_scan_full(ip):
    if not NMAP: return []
    scan_type = "-sS" if os.geteuid() == 0 else "-sT"
    try:
        proc = subprocess.run(
            [NMAP, scan_type, "-Pn", "-n", "-T4", "--open", "-p-",
             "-sV", "--version-light",
             "--host-timeout", "20m", "--min-rate", "300",
             "-oX", "-", ip],
            capture_output=True, text=True, timeout=1500)
        result = _parse_nmap_ports(proc.stdout)
        return result.get(ip, [])
    except Exception as e:
        log(f"full port scan failed for {ip}: {e}")
        return []

# ---------------------------------------------------------------- Tailscale --
def tailscale_status():
    if not TAILSCALE_BIN: return None
    try:
        r = subprocess.run([TAILSCALE_BIN,"status","--json"],
                           capture_output=True, text=True, timeout=5)
        if r.returncode != 0: return None
        return json.loads(r.stdout)
    except Exception as e:
        log(f"tailscale status failed: {e}")
        return None

def scan_tailscale_peers(peers):
    """Port-scan online Tailscale peers over the mesh (100.x.x.x) and return
    {tailscale_ip: [port dicts]}. Skips offline peers and the local self node."""
    if not NMAP: return {}
    online = [p for p in peers if p.get("online") and p.get("tailscale_ip")]
    if not online: return {}
    ips = [p["tailscale_ip"] for p in online]
    log(f"tailscale port-scanning {len(ips)} online peers")
    try:
        scan_type = "-sS" if os.geteuid() == 0 else "-sT"
        proc = subprocess.run(
            [NMAP, scan_type, "-Pn", "-n", "-T4", "--open",
             "-p", LIGHT_PORTS, "-sV", "--version-light",
             "--host-timeout", "30s", "--min-rate", "200",
             "-oX", "-"] + ips,
            capture_output=True, text=True, timeout=900)
        return _parse_nmap_ports(proc.stdout)
    except Exception as e:
        log(f"tailscale peer port scan failed: {e}")
        return {}

# ------------------------------------------------------------ type inference --
PRINTER_VENDORS = ("pantum","brother","hp","canon","epson","lexmark","ricoh","xerox","samsung electronics")
PHONE_VENDORS   = ("apple","samsung","xiaomi","oneplus","huawei","oppo","motorola","google")
VOIP_VENDORS    = ("polycom","yealink","grandstream","cisco-link","mitel","snom","obihai")
NET_VENDORS     = ("ubiquiti","tp-link","netgear","mikrotik","aruba","ruckus","juniper","cisco systems")
PI_VENDORS      = ("raspberry",)
SERVER_VENDORS  = ("dell","supermicro","hpe","lenovo","intel corporate","super micro")

def infer_type(vendor, ports, is_gateway=False, probed=None):
    """probed is an optional dict of host probes: {'ollama':bool,'openclaw':bool}"""
    if is_gateway: return "router"
    probed = probed or {}
    if probed.get("ollama"): return "ollama"
    if probed.get("openclaw"): return "openclaw"
    v = (vendor or "").lower()
    pset = {p["port"] for p in ports}
    if any(x in v for x in PI_VENDORS): return "pi"
    if any(x in v for x in VOIP_VENDORS) or 5060 in pset: return "voip"
    if any(x in v for x in PRINTER_VENDORS) or 9100 in pset or 631 in pset or 515 in pset: return "printer"
    if any(x in v for x in NET_VENDORS): return "ap"
    if any(x in v for x in SERVER_VENDORS): return "server"
    if any(x in v for x in PHONE_VENDORS) and not (pset & {22,80,443,445,3389}): return "phone"
    if pset & {22,3389}: return "server"
    if pset & {80,443,8080,8443}: return "server"
    if pset: return "device"
    return "unknown"

# ---------------------------------------------- Ollama / OpenClaw probes ---
def _http_get_json(url, timeout=2.0, api_key=None):
    try:
        hdrs = {"User-Agent": "LanApp/" + VERSION}
        if api_key:
            hdrs["Authorization"] = "Bearer " + api_key
        req = urllib.request.Request(url, headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None

def probe_ollama(ip, port=11434, timeout=2.0):
    """Return list of model names if this is an Ollama server, else None."""
    data = _http_get_json(f"http://{ip}:{port}/api/tags", timeout)
    if not data or "models" not in data: return None
    return [m.get("name") for m in data.get("models", []) if m.get("name")]

def probe_openclaw(ip, port=18789, timeout=2.0):
    """Return version string if this is an OpenClaw gateway, else None."""
    for path in ("/api/version", "/version", "/v1/models"):
        data = _http_get_json(f"http://{ip}:{port}{path}", timeout)
        if data: return data
    return None

PROVIDER_DEFAULTS = {
    "openai":     "https://api.openai.com/v1",
    "anthropic":  "https://api.anthropic.com",
    "gemini":     "https://generativelanguage.googleapis.com",
    "openrouter": "https://openrouter.ai/api/v1",
    "groq":       "https://api.groq.com/openai/v1",
    "together":   "https://api.together.xyz/v1",
    "mistral":    "https://api.mistral.ai/v1",
    "xai":        "https://api.x.ai/v1",
    "ollama":     "http://127.0.0.1:11434",
}

def query_provider_models(provider, url="", api_key=None, timeout=10.0):
    """Query available models for any AI provider (Ollama, OpenAI/compatible, Anthropic, Gemini)."""
    kind = (provider or "openai").strip().lower()
    base = (url or "").strip().rstrip("/") or PROVIDER_DEFAULTS.get(kind, "")
    if not base:
        raise ValueError("Provider URL is required")
    key = (api_key or "").strip() or None
    hdrs = {"User-Agent": "LanApp/" + VERSION, "Accept": "application/json"}

    if kind == "ollama" and not base.endswith("/v1"):
        if key:
            hdrs["Authorization"] = "Bearer " + key
        req = urllib.request.Request(base + "/api/tags", headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        models = []
        for m in d.get("models", []):
            name = m.get("name") or m.get("model")
            if name:
                det = m.get("details") or {}
                models.append({
                    "id": name,
                    "name": name,
                    "owned_by": det.get("family") or "ollama",
                    "size_gb": round((m.get("size") or 0) / (1024**3), 2) if m.get("size") else None,
                })
        return {"ok": True, "provider": kind, "url": base, "count": len(models), "models": models}

    if kind == "anthropic":
        if not key:
            raise ValueError("Anthropic requires an API key (x-api-key)")
        ep = base if base.endswith("/v1/models") else (base + "/models" if base.endswith("/v1") else base + "/v1/models")
        hdrs["x-api-key"] = key
        hdrs["anthropic-version"] = "2023-06-01"
        req = urllib.request.Request(ep, headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        models = []
        for m in d.get("data", []):
            mid = m.get("id")
            if mid:
                models.append({"id": mid, "name": m.get("display_name") or mid, "owned_by": "anthropic"})
        return {"ok": True, "provider": kind, "url": base, "count": len(models), "models": models}

    if kind == "gemini":
        if not key:
            raise ValueError("Gemini requires an API key")
        ep = base if "/models" in base else (base + "/v1beta/models" if not base.endswith("/v1beta") else base + "/models")
        sep = "&" if "?" in ep else "?"
        req = urllib.request.Request(f"{ep}{sep}key={urllib.parse.quote(key)}&pageSize=100", headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        models = []
        for m in d.get("models", []):
            mid = (m.get("name") or "").replace("models/", "")
            if mid:
                models.append({
                    "id": mid,
                    "name": m.get("displayName") or mid,
                    "owned_by": "google",
                    "context_length": m.get("inputTokenLimit"),
                })
        return {"ok": True, "provider": kind, "url": base, "count": len(models), "models": models}

    # Default: OpenAI / OpenAI-compatible (OpenAI, OpenRouter, Groq, vLLM, LM Studio, OmniRoute, OpenClaw)
    if key:
        hdrs["Authorization"] = "Bearer " + key
    ep = base if base.endswith("/models") else (base + "/models" if base.endswith("/v1") else base + "/v1/models")
    req = urllib.request.Request(ep, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.loads(r.read().decode("utf-8", "replace"))
    raw = d.get("data") if isinstance(d, dict) else (d if isinstance(d, list) else [])
    models = []
    for m in (raw or []):
        if isinstance(m, dict):
            mid = m.get("id") or m.get("name")
            if mid:
                models.append({
                    "id": mid,
                    "name": m.get("name") or mid,
                    "owned_by": m.get("owned_by") or kind,
                    "context_length": m.get("context_length") or m.get("max_model_len"),
                })
    models.sort(key=lambda x: x["id"].lower())
    return {"ok": True, "provider": kind, "url": base, "count": len(models), "models": models}

def _list_models(url, kind, timeout=4.0, api_key=None):
    """Return list of model names available at the endpoint, or [] on failure."""
    try:
        res = query_provider_models(kind, url, api_key=api_key, timeout=timeout)
        return [m["id"] for m in res.get("models", []) if m.get("id")]
    except Exception:
        return []

SYSTEM_PROMPT = ("You are a concise network-security and protocol expert. "
                 "Answer in 2-3 sentences max. State the common service, "
                 "typical use, and any notable security concern. No fluff. "
                 "If asked for a recommendation, give a specific number/value.")

def _do_chat_call(url, kind, model, messages, max_tokens, timeout=20, api_key=None):
    """Single chat round-trip with a full messages list. Returns text or raises."""
    url = url.rstrip("/")
    # Always prepend our system prompt; drop any system messages the caller sent.
    msgs = [{"role":"system","content":SYSTEM_PROMPT}] + \
           [m for m in messages if m.get("role") in ("user","assistant") and m.get("content")]
    hdrs = {"Content-Type": "application/json"}
    if api_key:
        hdrs["Authorization"] = "Bearer " + api_key
    if kind == "ollama":
        payload = {"model": model, "stream": False, "messages": msgs,
                   "options":{"num_predict": max_tokens}}
        req = urllib.request.Request(url + "/api/chat",
            data=json.dumps(payload).encode(),
            headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read().decode("utf-8","replace"))
            if d.get("error"):
                raise RuntimeError(f"ollama error: {d['error']}")
            return d.get("message",{}).get("content","").strip()
    else:  # openai-compat / openclaw
        payload = {"model": model, "max_tokens": max_tokens, "messages": msgs}
        base = url if url.endswith("/v1") else url + "/v1"
        req = urllib.request.Request(base + "/chat/completions",
            data=json.dumps(payload).encode(),
            headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read().decode("utf-8","replace"))
            if d.get("error"):
                raise RuntimeError(f"openclaw error: {d['error']}")
            msg = (d.get("choices") or [{}])[0].get("message") or {}
            # reasoning models (task:free / beam-free) return content=None and
            # put the actual text in reasoning_content - never .strip() a None.
            txt = (msg.get("content") or msg.get("reasoning_content") or "")
            return txt.strip() if isinstance(txt, str) else ""

def ai_chat(question_or_messages, max_tokens=220):
    """Send a question (string) OR a messages list to the default endpoint.
       Returns (text, source) or (None, reason).
       Multi-turn supported: pass [{role,content}, ...]. System prompt is auto-prepended."""
    ep = default_endpoint()
    if not ep: return (None, "no AI endpoint configured")
    url   = (ep.get("url") or "").rstrip("/")
    model = (ep.get("model") or "").strip()
    kind  = (ep.get("kind") or "ollama").lower()
    key   = ep.get("api_key") or None
    name  = ep.get("name") or url

    # Normalize input → messages list
    if isinstance(question_or_messages, list):
        messages = question_or_messages
    else:
        messages = [{"role":"user","content": str(question_or_messages)}]

    # 1) try configured model
    if model:
        try:
            txt = _do_chat_call(url, kind, model, messages, max_tokens, api_key=key)
            if txt: return (txt, f"{name} ({model})")
        except urllib.error.HTTPError as e:
            log(f"ai_chat: {kind} {model} -> HTTP {e.code} on {url}")
            if e.code not in (404, 400):
                return (None, f"{name}: HTTP {e.code} {e.reason}")
        except urllib.error.URLError as e:
            return (None, f"{name}: cannot reach endpoint ({e.reason})")
        except Exception as e:
            log(f"ai_chat: {kind} {model} -> {e}")

    # 2) auto-fallback to a smaller available model
    available = _list_models(url, kind, api_key=key)
    if not available:
        return (None, f"{name}: no models available (or endpoint unreachable)")
    def _rank(n):
        s = n.lower()
        for keyword, score in (("1b",0),("1.5b",1),("3b",2),("4b",3),("7b",4),("8b",5),
                                ("13b",6),("30b",7),("70b",9),("cloud",9),("480b",10)):
            if keyword in s: return score - (1 if ("instruct" in s or "chat" in s) else 0)
        return 4
    candidates = sorted(available, key=_rank)[:3]
    log(f"ai_chat: '{model}' unusable; trying fallback {candidates}")
    last_err = None
    for m in candidates:
        try:
            txt = _do_chat_call(url, kind, m, messages, max_tokens, timeout=15, api_key=key)
            if txt: return (txt, f"{name} ({m} · fallback)")
        except urllib.error.HTTPError as e:
            last_err = f"HTTP {e.code}"; log(f"ai_chat fallback {m} -> {last_err}"); continue
        except Exception as e:
            last_err = str(e); log(f"ai_chat fallback {m} -> {last_err}"); continue
    return (None, f"{name}: tried {candidates}, last error: {last_err}. Available: {', '.join(available[:6])}")


AGENT_MAX_ITERS = 5
AGENT_CMD_TIMEOUT = 10   # seconds per command execution
AGENT_OUT_LIMIT = 1500   # chars truncated per tool result

# ============================================================================
#  CURATED READ-ONLY TOOLS (always available, non-injectable)
# ============================================================================
CURATED_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "set_host_label",
            "description": "Update a host's identity: friendly human name (label), tags, device role/type override (moves it to the matching Logical Map zone), and/or Sentinel trusted whitelist status. Keyed by MAC so it survives IP changes.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "IPv4 address of the host"},
                    "mac": {"type": "string", "description": "MAC address (alternative to ip; preferred if known)"},
                    "label": {"type": "string", "description": "Short human name, e.g. 'Office Laptop'"},
                    "tags": {"type": "array", "items": {"type": "string"},
                             "description": "Replace the tag set, e.g. ['laptop','personal']. Lowercase, short."},
                    "device_type": {"type": "string", "description": "Role override: router, server, ollama, openclaw, pi, ap, printer, voip, phone, iot, media, device, unknown, or auto"},
                    "trusted": {"type": "boolean", "description": "Sentinel trust whitelist flag (only set true with operator intent)"},
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_activity_and_alerts",
            "description": "Get Sentinel alerts (new_device, ip_change, port_down) and recent network changes across scans.",
            "parameters": {
                "type": "object",
                "properties": {
                    "unack_only": {"type": "boolean", "description": "If true, only return unacknowledged alerts"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "acknowledge_alerts",
            "description": "Acknowledge a Sentinel alert by id, or acknowledge all unacknowledged alerts (all=true).",
            "parameters": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer", "description": "Specific alert ID to acknowledge"},
                    "all": {"type": "boolean", "description": "Set true to acknowledge all unacknowledged alerts"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "trigger_lan_scan",
            "description": "Trigger an immediate LAN discovery scan (or report progress if a scan is already running).",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_host_details",
            "description": "Inspect one host in detail: identity, role, trust status, open/down ports, hardware profile, Tailscale match, and recent observation history.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "IPv4 address of the host"},
                    "mac": {"type": "string", "description": "MAC address of the host"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "wake_on_lan",
            "description": "Send a Wake-on-LAN magic packet to wake a host by MAC or IP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "mac": {"type": "string", "description": "MAC address of the target host"},
                    "ip": {"type": "string", "description": "IPv4 address (resolved to MAC)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_or_set_retention",
            "description": "Read or update LanApp's data retention settings (scan_days, obs_days, stale_days). Omit all parameters to read current values.",
            "parameters": {
                "type": "object",
                "properties": {
                    "scan_days": {"type": "integer", "description": "Days to keep scan records (1-3650)"},
                    "obs_days": {"type": "integer", "description": "Days to keep per-scan observation history (1-3650)"},
                    "stale_days": {"type": "integer", "description": "Days before flagging unseen hosts as stale (1-3650)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_stale_hosts",
            "description": "Preview stale unnamed hosts that haven't been seen recently (read-only preview).",
            "parameters": {
                "type": "object",
                "properties": {
                    "days": {"type": "integer", "description": "Inactivity threshold in days (default: configured stale_days)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "query_provider_models",
            "description": "Query live available models from any AI provider (ollama, openai, anthropic, gemini, openrouter, groq, together, mistral, xai, or a configured endpoint by name).",
            "parameters": {
                "type": "object",
                "properties": {
                    "endpoint_name": {"type": "string", "description": "Name of a saved AI endpoint in Settings (uses its saved URL and API key)"},
                    "provider": {"type": "string", "description": "Provider kind: ollama, openai, anthropic, gemini, openrouter, groq, together, mistral, xai"},
                    "url": {"type": "string", "description": "Optional base URL override"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "manage_static_hosts",
            "description": "List, add, or remove pinned static hosts that LanApp always tracks even if unreachable.",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "description": "list, add, or remove"},
                    "ip": {"type": "string", "description": "IPv4 address (for add/remove)"},
                    "label": {"type": "string", "description": "Optional label (for add)"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_hardware_profiles",
            "description": "List measured and inferred hardware profiles (board, CPU, RAM, OS, role) for LAN hosts.",
            "parameters": {
                "type": "object",
                "properties": {
                    "filter": {"type": "string", "description": "Optional substring filter (IP, name, OS, CPU, board)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "manage_scan_schedule",
            "description": "Read or update LanApp's automatic scan schedule (mode: manual, interval, or randomized; interval_minutes; max_per_day). Omit arguments to read current schedule.",
            "parameters": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "description": "manual, interval, or randomized"},
                    "interval_minutes": {"type": "integer", "description": "Interval in minutes (for interval mode, 10-1440)"},
                    "max_per_day": {"type": "integer", "description": "Max scans per day (for randomized mode, 1-48)"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "hygiene_audit",
            "description": "Run or inspect the bounded 30-second passive plaintext-HTTP hygiene audit (60s cooldown, redacted findings).",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "description": "status, start, or stop"},
                },
                "required": ["action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "find_tagged",
            "description": "Find hosts carrying a tag or label. Use to answer 'what is tagged laptop' or 'find the office laptop'.",
            "parameters": {
                "type": "object",
                "properties": {"tag": {"type": "string", "description": "Tag name to search for"}},
                "required": ["tag"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_hosts",
            "description": "List the current network inventory: hostname, IP, OS, online status, and key open ports. Use this first to see what machines are known.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "hostname_lookup",
            "description": "Resolve the hostname for an IP address (reverse-DNS against Tailscale and LAN, plus an actual hostname handshake). Returns the machine's name.",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string", "description": "IPv4 address, e.g. 192.168.1.50"}},
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "reverse_dns",
            "description": "Do a DNS PTR lookup for an IP address. Returns the reverse-DNS name if configured.",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string", "description": "IPv4 address"}},
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ping",
            "description": "Check whether a host is online via ICMP ping. Returns up/down and round-trip time.",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string", "description": "IPv4 address"}},
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "port_scan",
            "description": "Light port scan of a host to see what services are open and their identified products/versions (helps identify what a machine is).",
            "parameters": {
                "type": "object",
                "properties": {"ip": {"type": "string", "description": "IPv4 address"}},
                "required": ["ip"],
            },
        },
    },
]


def _run_cmd_fixed(cmd):
    """Run a FIXED (hard-coded, not model-injected) command list with a timeout.
    Returns stdout or an error string. This is the safe executor for curated
    tools — the command arguments come from OUR code, not the model's shell."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=AGENT_CMD_TIMEOUT, errors="replace")
        out = (r.stdout or "").strip() + (("\n" + (r.stderr or "").strip()) if r.returncode != 0 and r.stderr else "")
        return out[:AGENT_OUT_LIMIT] or f"(returncode {r.returncode}, no output)"
    except subprocess.TimeoutExpired:
        return f"(timed out after {AGENT_CMD_TIMEOUT}s)"
    except Exception as e:
        return f"(error: {e})"


def agent_tool_list_hosts(args):
    """Return current inventory from DB: tailscale_peers + observations."""
    lines = []
    with db() as c:
        for r in c.execute(
            "SELECT hostname, tailscale_ip, os, online FROM tailscale_peers "
            "ORDER BY hostname"):
            state = "online" if r["online"] else "offline"
            ports = ""
            try:
                pj = json.loads(r.get("ports_json") or "[]")
                openp = sorted({p.get("port") for p in pj})
                if openp:
                    ports = " ports=" + ",".join(str(x) for x in openp)
            except Exception:
                pass
            lab = ""
            tgs = []
            try:
                row = c.execute("SELECT mac, label FROM hosts WHERE label IS NOT NULL "
                                "AND label<>'' AND (vendor LIKE ? OR device_type LIKE ?)",
                                (f"%{r['hostname'] or '@@@'}%", "%")).fetchone()
            except Exception:
                row = None
            lines.append(f"  {r['hostname'] or '?'}  {r['tailscale_ip']}  {r['os'] or '?'}  {state}{ports}")
    return "Tailscale peers:\n" + ("\n".join(lines) if lines else "  (none)") + \
           "\n\nLAN observations:\n" + agent_tool_lan_obs()


def agent_tool_lan_obs():
    lines = []
    with db() as c:
        for r in c.execute(
            "SELECT o.ip, o.mac, o.hostname, h.vendor, h.device_type, h.label "
            "FROM observations o LEFT JOIN hosts h ON h.mac=o.mac "
            "WHERE o.scan_id=(SELECT id FROM scans ORDER BY id DESC LIMIT 1) "
            "ORDER BY o.ip"):
            hn = r["hostname"] or ""
            vend = (r["vendor"] or "").strip() or "?"
            dty = r["device_type"] or "?"
            lab = (r["label"] or "").strip()
            tgs = [x[0] for x in c.execute(
                "SELECT tag FROM tags WHERE mac=? ORDER BY tag", (r["mac"],))]
            ident = lab or hn or vend
            line = f"  {r['ip']}  {ident}  [{dty}] {vend}"
            if lab and hn and lab != hn:
                line += f"  (hostname={hn})"
            if tgs:
                line += "  tags=" + ",".join(tgs)
            lines.append(line)
    return "\n".join(lines) if lines else "  (none)"


def agent_tool_hostname_lookup(args):
    ip = (args.get("ip") or "").strip()
    try:
        ipaddress.ip_address(ip)
    except Exception:
        return "(invalid IP)"
    # 1) reverse DNS
    rdns = resolve_hostname(ip, timeout=1.0)
    # 2) Tailscale DB
    db_name = ""
    with db() as c:
        r = c.execute("SELECT hostname FROM tailscale_peers WHERE tailscale_ip=?", (ip,)).fetchone()
        db_name = r["hostname"] if r else ""
    # 3) actual hostname via a lightweight TCP handshake is unreliable; try
    #    an SSH banner-less connect is not feasible without creds. Use reverse
    #    DNS via socket only (non-invasive).
    parts = []
    if db_name:
        parts.append(f"tailscale name: {db_name}")
    if rdns:
        parts.append(f"reverse-DNS: {rdns}")
    if not parts:
        return "No name found for {ip}. It may be an unregistered LAN device. Try port_scan or list_hosts."
    return "; ".join(parts)


def agent_tool_reverse_dns(args):
    ip = (args.get("ip") or "").strip()
    try:
        ipaddress.ip_address(ip)
    except Exception:
        return "(invalid IP)"
    name = resolve_hostname(ip, timeout=1.0)
    return name or f"No PTR/reverse-DNS record for {ip}."


def agent_tool_ping(args):
    ip = (args.get("ip") or "").strip()
    try:
        ipaddress.ip_address(ip)
    except Exception:
        return "(invalid IP)"
    return _run_cmd_fixed(["ping", "-c", "2", "-W", "2", ip])


def agent_tool_port_scan(args):
    ip = (args.get("ip") or "").strip()
    try:
        ipaddress.ip_address(ip)
    except Exception:
        return "(invalid IP)"
    result = port_scan_light([ip])
    plist = result.get(ip, [])
    if not plist:
        return f"No open ports detected on {ip} (light scan)."
    out = [f"Open services on {ip}:"]
    for p in plist:
        prod = p.get("product") or ""
        ver = p.get("version") or ""
        svc = p.get("service") or p.get("proto") or "?"
        detail = f" ({prod} {ver})".strip() if prod or ver else ""
        out.append(f"  {p.get('proto')}/{p.get('port')} {svc}{detail}")
    return "\n".join(out)


# ============================================================================
#  ALLOWLIST EXECUTION (extra commands you approve)
# ============================================================================
def _get_allowlist():
    return settings_get("ai_allowlist", []) or []


def agent_tool_run_command(args):
    """Run a user-approved command. The command MUST start with an allowed
    prefix from the `ai_allowlist` setting (e.g. ['ssh', 'dig', 'getent']).
    Anything else is refused. Command is shlex-split (no shell injection)."""
    cmd = (args.get("command") or "").strip()
    if not cmd:
        return "(no command provided)"
    allowlist = [s.strip().lower() for s in _get_allowlist() if s and s.strip()]
    if not allowlist:
        return "(command execution disabled: no ai_allowlist entries configured)"
    first = shlex.split(cmd)[0].lower()
    if not any(first == a or first.startswith(a) for a in allowlist):
        return f"(refused: command '{first}' not in allowlist. Allowed: {', '.join(allowlist) or 'none'})"
    try:
        argv = shlex.split(cmd)
    except ValueError as e:
        return f"(bad command quoting: {e})"
    return _run_cmd_fixed(argv)


# ============================================================================
#  TOOL DISPATCH
# ============================================================================
def agent_tool_set_label(args=None, **kw):
    """Set a host's label, tags, role override (device_type), and/or trusted flag."""
    if isinstance(args, dict):
        kw = dict(args)
    ip = kw.get("ip")
    mac = kw.get("mac")
    label = kw.get("label")
    tags = kw.get("tags")
    device_type = kw.get("device_type")
    trusted = kw.get("trusted")
    if not ip and not mac:
        return json.dumps({"ok": False, "error": "need ip or mac"})
    if label is None and tags is None and device_type is None and trusted is None:
        return json.dumps({"ok": False, "error": "need label, tags, device_type, or trusted"})
    if tags is not None and not isinstance(tags, list):
        return json.dumps({"ok": False, "error": "tags must be a list"})
    res = set_label(mac=mac, ip=ip, label=label, tags=tags, device_type=device_type, trusted=trusted)
    if not res:
        return json.dumps({"ok": False, "error": "host not found for that mac/ip"})
    return json.dumps({
        "ok": True, "mac": res["mac"], "label": res.get("label") or "",
        "device_type": res.get("device_type") or "", "trusted": bool(res.get("trusted")),
        "tags": res.get("tags") or [],
    })


def agent_tool_find_tagged(args=None, **kw):
    """Find hosts whose tag or label matches (case-insensitive substring)."""
    if isinstance(args, dict):
        tag = args.get("tag")
    else:
        tag = args or kw.get("tag")
    q = (tag or "").strip().lower()
    if not q:
        return json.dumps({"ok": False, "error": "need tag"})
    with db() as c:
        rows = c.execute("""SELECT h.mac, h.label, h.vendor, h.device_type, h.trusted,
                                   (SELECT o.ip FROM observations o WHERE o.mac=h.mac
                                     ORDER BY o.scan_id DESC LIMIT 1) ip,
                                   (SELECT o.hostname FROM observations o WHERE o.mac=h.mac
                                     ORDER BY o.scan_id DESC LIMIT 1) hostname
                            FROM hosts h
                            WHERE LOWER(COALESCE(h.label,'')) LIKE ?
                               OR h.mac IN (SELECT mac FROM tags WHERE tag LIKE ?)""",
                         (f"%{q}%", f"%{q}%")).fetchall()
        out = []
        for r in rows:
            out.append({"mac": r[0], "label": r[1] or "", "ip": r[5] or "",
                        "hostname": r[6] or "", "vendor": r[2] or "",
                        "device_type": r[3] or "", "trusted": bool(r[4]),
                        "tags": [x[0] for x in c.execute(
                            "SELECT tag FROM tags WHERE mac=? ORDER BY tag", (r[0],))]})
    return json.dumps({"ok": True, "tag": tag, "count": len(out), "hosts": out})


def agent_tool_get_activity(args=None):
    args = args or {}
    unack_only = bool(args.get("unack_only"))
    data = activity_payload()
    if unack_only:
        data["alerts"] = [a for a in data["alerts"] if not a.get("acknowledged")]
    return json.dumps(data)


def agent_tool_ack_alerts(args=None):
    args = args or {}
    with db() as c:
        if args.get("all"):
            c.execute("UPDATE alerts SET acknowledged=1 WHERE acknowledged=0")
            return json.dumps({"ok": True, "acknowledged": "all"})
        if args.get("id") is not None:
            c.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (int(args["id"]),))
            return json.dumps({"ok": True, "acknowledged_id": int(args["id"])})
    return json.dumps({"ok": False, "error": "provide id or all:true"})


def agent_tool_trigger_scan(args=None):
    if SCAN_STATE.get("running"):
        return json.dumps({"ok": True, "status": "already_running", "step": SCAN_STATE.get("step"), "progress": SCAN_STATE.get("progress")})
    threading.Thread(target=run_scan, daemon=True).start()
    return json.dumps({"ok": True, "status": "started"})


def agent_tool_host_details(args=None):
    args = args or {}
    ip = (args.get("ip") or "").strip()
    mac = (args.get("mac") or "").strip().upper()
    lp = latest_payload()
    match = None
    for h in lp.get("hosts", []):
        if (mac and h.get("mac", "").upper() == mac) or (ip and h.get("ip") == ip):
            match = h
            break
    if not match:
        return json.dumps({"ok": False, "error": "host not found in latest scan"})
    hist = host_history(match["mac"])[:10]
    return json.dumps({"ok": True, "host": match, "recent_history": hist})


def agent_tool_wol(args=None):
    args = args or {}
    mac = (args.get("mac") or "").strip()
    ip = (args.get("ip") or "").strip()
    if not mac and ip:
        with db() as c:
            mac = _resolve_mac(c, None, ip) or ""
    if not mac:
        return json.dumps({"ok": False, "error": "could not resolve MAC address"})
    return json.dumps(send_wol(mac))


def agent_tool_retention(args=None):
    args = args or {}
    if any(k in args and args[k] is not None for k in ("scan_days", "obs_days", "stale_days")):
        ret = set_retention(args)
        return json.dumps({"ok": True, "updated": True, "retention": ret})
    return json.dumps({"ok": True, "retention": get_retention()})


def agent_tool_stale_hosts(args=None):
    args = args or {}
    days = int(args.get("days") or get_retention()["stale_days"])
    cands = purge_hosts(days, False, dry_run=True)
    return json.dumps({"ok": True, "days": days, "count": len(cands), "candidates": cands[:30]})


def agent_tool_query_models(args=None):
    args = args or {}
    ep_name = (args.get("endpoint_name") or "").strip().lower()
    provider = (args.get("provider") or "").strip().lower()
    url = (args.get("url") or "").strip()
    api_key = None
    if ep_name:
        for e in get_endpoints():
            if ep_name in (e.get("name") or "").lower():
                provider = provider or (e.get("kind") or "ollama").lower()
                url = url or (e.get("url") or "")
                api_key = e.get("api_key") or None
                break
    elif not url and not provider:
        ep = default_endpoint()
        if ep:
            provider = (ep.get("kind") or "ollama").lower()
            url = ep.get("url") or ""
            api_key = ep.get("api_key") or None
    elif provider:
        for e in get_endpoints():
            if (e.get("kind") or "").lower() == provider and e.get("api_key"):
                api_key = e.get("api_key")
                url = url or (e.get("url") or "")
                break
    try:
        res = query_provider_models(provider or "openai", url=url, api_key=api_key, timeout=10.0)
        res["models"] = res["models"][:50]
        return json.dumps(res)
    except Exception as e:
        return json.dumps({"ok": False, "error": str(e)})


def agent_tool_static_hosts(args=None):
    args = args or {}
    act = (args.get("action") or "list").strip().lower()
    cur = settings_get("static_hosts", []) or []
    if act == "list":
        return json.dumps({"ok": True, "static_hosts": cur})
    ip = (args.get("ip") or "").strip()
    if not ip:
        return json.dumps({"ok": False, "error": "ip is required"})
    if act == "add":
        try:
            ipaddress.ip_address(ip)
        except Exception:
            return json.dumps({"ok": False, "error": "invalid IP"})
        label = (args.get("label") or "").strip()
        cur = [x for x in cur if x.get("ip") != ip] + [{"ip": ip, "label": label}]
        settings_set("static_hosts", cur)
        return json.dumps({"ok": True, "added": ip, "static_hosts": cur})
    if act == "remove":
        cur = [x for x in cur if x.get("ip") != ip]
        settings_set("static_hosts", cur)
        return json.dumps({"ok": True, "removed": ip, "static_hosts": cur})
    return json.dumps({"ok": False, "error": "action must be list, add, or remove"})


def agent_tool_profiles(args=None):
    args = args or {}
    flt = (args.get("filter") or "").strip().lower()
    data = profiles_payload()
    rows = data.get("profiles", [])
    if flt:
        rows = [r for r in rows if flt in json.dumps(r).lower()]
    summary = []
    for r in rows[:25]:
        p = r.get("profile") or {}
        summary.append({
            "ip": r.get("ip"), "name": r.get("label") or r.get("hostname") or r.get("vendor"),
            "board": p.get("board"), "cpu": p.get("cpu"), "ram_mb": p.get("ram_mb"),
            "os": p.get("os"), "role": p.get("role"), "source": p.get("source"),
        })
    return json.dumps({"ok": True, "count": len(rows), "profiles": summary})


def _fmt_host_line(h):
    """One-line host summary for the agent: prefer human label over raw fields."""
    name = h.get("label") or h.get("hostname") or h.get("vendor") or "unknown"
    bits = [f"{name} ({h.get('ip') or '?'})"]
    if h.get("label") and h.get("hostname") and h["label"] != h["hostname"]:
        bits.append(f"hostname={h['hostname']}")
    if h.get("tags"):
        bits.append("tags=" + ",".join(h["tags"]))
    if h.get("device_type") and h["device_type"] != "unknown":
        bits.append(h["device_type"])
    return " ".join(bits)

AGENT_TOOL_FUNCS = {
    "list_hosts": agent_tool_list_hosts,
    "hostname_lookup": agent_tool_hostname_lookup,
    "reverse_dns": agent_tool_reverse_dns,
    "ping": agent_tool_ping,
    "port_scan": agent_tool_port_scan,
    "run_command": agent_tool_run_command,
    "set_host_label": agent_tool_set_label,
    "find_tagged": agent_tool_find_tagged,
    "get_activity_and_alerts": agent_tool_get_activity,
    "acknowledge_alerts": agent_tool_ack_alerts,
    "trigger_lan_scan": agent_tool_trigger_scan,
    "get_host_details": agent_tool_host_details,
    "wake_on_lan": agent_tool_wol,
    "get_or_set_retention": agent_tool_retention,
    "list_stale_hosts": agent_tool_stale_hosts,
    "query_provider_models": agent_tool_query_models,
    "manage_static_hosts": agent_tool_static_hosts,
    "list_hardware_profiles": agent_tool_profiles,
    "manage_scan_schedule": lambda a=None: json.dumps({"ok": True, "schedule": set_schedule(a) if (a and any(k in a for k in ("mode","interval_minutes","max_per_day"))) else get_schedule()}),
    "hygiene_audit": lambda a=None: json.dumps(hygiene_control((a or {}).get("action") or "status")[1]),
}





def _agent_tool_specs():
    """Curated tools + run_command (if allowlist non-empty)."""
    specs = [dict(t) for t in CURATED_TOOLS]
    if _get_allowlist():
        specs.append({
            "type": "function",
            "function": {
                "name": "run_command",
                "description": "Run an ALLOWLISTED command. The command must start with one of the allowed prefixes configured in ai_allowlist. Use only for commands you would run to inspect a machine.",
                "parameters": {
                    "type": "object",
                    "properties": {"command": {"type": "string", "description": "Shell command line, must begin with an allowed prefix (e.g. ssh, dig, getent)."}},
                    "required": ["command"],
                },
            },
        })
    return specs


def _agent_do_tool_call(url, kind, model, messages, tools, timeout=30, api_key=None):
    """Send a chat request with tools, get back the raw dict (may contain
    tool_calls). Returns the decoded JSON or raises."""
    hdrs = {"Content-Type": "application/json"}
    if api_key:
        hdrs["Authorization"] = "Bearer " + api_key
    if kind == "ollama":
        payload = {"model": model, "stream": False, "messages": messages,
                   "tools": tools, "options": {"num_predict": 512}}
        req = urllib.request.Request(url + "/api/chat",
            data=json.dumps(payload).encode(),
            headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    else:  # openai-compat / openclaw
        payload = {"model": model, "messages": messages, "tools": tools,
                   "max_tokens": 512}
        base = url if url.endswith("/v1") else url + "/v1"
        req = urllib.request.Request(base + "/chat/completions",
            data=json.dumps(payload).encode(),
            headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))


def _agent_extract_tool_calls(d, kind):
    """Normalize tool_calls from either API shape. Returns list of
    (name, args_dict)."""
    if kind == "ollama":
        calls = (d.get("message") or {}).get("tool_calls") or []
        return [(c.get("function", {}).get("name"),
                 _flatten_ollama_args(c.get("function", {}).get("arguments")))
                for c in calls if c.get("function", {}).get("name")]
    else:  # openai tool_calls
        calls = d.get("choices", [{}])[0].get("message", {}).get("tool_calls") or []
        out = []
        for c in calls:
            fn = c.get("function") or {}
            name = fn.get("name")
            args = fn.get("arguments")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except Exception:
                    args = {}
            out.append((name, dict(args) if isinstance(args, dict) else {}))
        return out


def _flatten_ollama_args(args):
    """Ollama sometimes returns arguments as {param: {index:0, value:X}}."""
    if isinstance(args, dict):
        out = {}
        for k, v in args.items():
            if isinstance(v, dict) and "value" in v:
                out[k] = v["value"]
            else:
                out[k] = v
        return out
    return {}


def _agent_content_or_fallback(d, kind):
    if kind == "ollama":
        return (d.get("message") or {}).get("content") or ""
    return (d.get("choices", [{}])[0].get("message") or {}).get("content") or ""


def agentic_chat(question_or_messages, max_tokens=512, max_iters=AGENT_MAX_ITERS):
    """Agentic chat: answer a question using curated tools + allowlisted
    commands. Returns (answer_text, source) or (None, reason).

    The LLM decides which tools to call, LanApp executes them safely, and we
    loop until the LLM either answers or stops calling tools."""
    ep = default_endpoint()
    if not ep:
        return (None, "no AI endpoint configured")
    url   = (ep.get("url") or "").rstrip("/")
    model = (ep.get("model") or "").strip()
    kind  = (ep.get("kind") or "ollama").lower()
    key   = ep.get("api_key") or None
    name  = ep.get("name") or url
    if not model:
        return (None, f"{name}: no model set on endpoint")

    # Build message history: system + conversation. Tool results use the
    # native "tool" role where supported (ollama supports role:'tool').
    system = SYSTEM_PROMPT + (
        "\n\nYou are the built-in AI assistant for LanApp (Network Atlas & built-in Sentinel). "
        "You have direct tools to inspect and manage all aspects of the app: "
        "list_hosts, get_host_details, hostname_lookup, reverse_dns, ping, port_scan, wake_on_lan, "
        "trigger_lan_scan, set_host_label (label, tags, device_type role override, and Sentinel trusted whitelist), "
        "find_tagged, get_activity_and_alerts, acknowledge_alerts, get_or_set_retention, "
        "list_stale_hosts, manage_static_hosts, list_hardware_profiles, query_provider_models, "
        "manage_scan_schedule, and hygiene_audit. "
        "Always use your tools directly to answer questions or perform actions — never claim you lack access "
        "when a tool exists. Never auto-trust an unknown MAC unless the user explicitly asks to trust it. Be concise.")
    if isinstance(question_or_messages, list):
        msgs = [{"role": "system", "content": system}] + [
            dict(m) for m in question_or_messages
            if m.get("role") in ("user", "assistant") and m.get("content")]
    else:
        msgs = [{"role": "system", "content": system},
                {"role": "user", "content": str(question_or_messages)}]
    msgs = [m for m in msgs if m.get("content")]

    tools = _agent_tool_specs()
    for _ in range(max_iters):
        try:
            d = _agent_do_tool_call(url, kind, model, msgs, tools, api_key=key)
        except urllib.error.HTTPError as e:
            if e.code in (404, 400):
                # Endpoint may not support tools — fall back to plain ai_chat.
                log(f"agentic_chat: {kind} {model} -> HTTP {e.code}; falling back to plain chat")
                txt, src = ai_chat(question_or_messages, max_tokens=max_tokens)
                return (txt, f"{src} · no-tools")
            return (None, f"{name}: HTTP {e.code} {e.reason}")
        except urllib.error.URLError as e:
            return (None, f"{name}: cannot reach endpoint ({e.reason})")
        except Exception as e:
            log(f"agentic_chat: {e}")
            return (None, f"{name}: {e}")

        calls = _agent_extract_tool_calls(d, kind)
        if not calls:
            # No tool calls → the model answered. Return its content.
            text = _agent_content_or_fallback(d, kind).strip()
            return ((text or "(no response)", f"{name} ({model})")
                    if text else (None, f"{name}: empty response"))

        # Execute tool calls, append as properly matched assistant + tool messages.
        tc_msgs = []
        tool_results = []
        for idx, (tname, targs) in enumerate(calls):
            fn = AGENT_TOOL_FUNCS.get(tname)
            if not fn:
                result = f"(unknown tool: {tname})"
                log(f"agentic_chat: model called unknown tool '{tname}'")
            else:
                try:
                    result = fn(targs)
                except Exception as e:
                    result = f"(tool error: {e})"
                    log(f"agentic_chat: tool {tname} failed: {e}")
            cid = f"call_{abs(hash((tname, json.dumps(targs, sort_keys=True), idx, len(msgs)))) & 0xffffffff}"
            tc_msgs.append(_tool_call_msg(tname, targs, call_id=cid, kind=kind))
            tool_results.append((cid, tname, str(result)))
            log(f"agentic_chat: tool {tname}({json.dumps(targs)}) -> {str(result)[:120]}")
        msgs.append({"role": "assistant", "content": "", "tool_calls": tc_msgs})
        for cid, tname, res_str in tool_results:
            msgs.append({"role": "tool", "tool_call_id": cid, "tool_name": tname, "name": tname, "content": res_str})
    return (None, f"{name}: reached max tool iterations ({max_iters})")


def _tool_call_msg(name, args, call_id=None, kind="ollama"):
    """Tool-call message structure compatible with both Ollama and OpenAI-compatible APIs."""
    cid = call_id or f"call_{abs(hash((name, json.dumps(args)))) & 0xffffffff}"
    arg_val = args if kind == "ollama" else json.dumps(args)
    return {
        "id": cid,
        "type": "function",
        "function": {"name": name, "arguments": arg_val},
    }


def ai_chat_agent(question_or_messages, max_tokens=220):
    """Public entry: prefer the agentic path for questions that may need
    command/tool execution; fall back to plain chat when the endpoint can't
    do tools. This is what /api/ask dispatches to."""
    try:
        return agentic_chat(question_or_messages, max_tokens=max_tokens)
    except Exception as e:
        log(f"ai_chat_agent fell back to plain chat: {e}")
        return ai_chat(question_or_messages, max_tokens=max_tokens)


def describe_port(port, force_ai=False):
    """Return {description, source} for a port number, AI-fall-back if unknown."""
    p = int(port)
    if not force_ai and p in KNOWN_PORTS:
        name, desc = KNOWN_PORTS[p]
        return {"port": p, "service": name, "description": desc, "source": "builtin"}
    # check cache
    with db() as c:
        r = c.execute("SELECT description, source, fetched_at FROM port_ai_cache WHERE port=?", (p,)).fetchone()
        if r and not force_ai:
            return {"port": p, "service": "", "description": r["description"],
                    "source": r["source"], "fetched_at": r["fetched_at"]}
    # ask AI
    q = (f"What is TCP/UDP port {p} typically used for? Name the most common "
         f"service and protocol. Mention security notes if relevant.")
    text, src = ai_chat(q)
    if not text:
        if p in KNOWN_PORTS:
            name, desc = KNOWN_PORTS[p]
            return {"port": p, "service": name, "description": desc, "source": "builtin"}
        return {"port": p, "service": "", "description": f"(unknown — {src})", "source": "none"}
    with db() as c:
        c.execute("INSERT INTO port_ai_cache(port,description,source,fetched_at) "
                  "VALUES(?,?,?,?) ON CONFLICT(port) DO UPDATE SET "
                  "description=excluded.description, source=excluded.source, fetched_at=excluded.fetched_at",
                  (p, text, src, datetime.now().isoformat(timespec="seconds")))
    return {"port": p, "service": "", "description": text, "source": src}

# --------------------------------------------------------------- scan state --
SCAN_LOCK = threading.Lock()
SCAN_STATE = {"running": False, "step": "idle", "progress": 0, "scan_id": None,
              "error": None, "started_at": None, "finished_at": None}
FULL_SCANS = {}  # ip -> {"running":bool, "ports":[...], "started_at":..., "error":...}
FULL_LOCK = threading.Lock()

def run_scan():
    with SCAN_LOCK:
        if SCAN_STATE["running"]:
            log("scan already running"); return
        SCAN_STATE.update({"running": True, "step": "init", "progress": 0,
                           "error": None, "started_at": datetime.now().isoformat(timespec="seconds"),
                           "finished_at": None})
    try:
        purge_old()
        lan = detect_lan()
        if not lan["cidr"]:
            raise RuntimeError("No LAN CIDR detected -- check `ip route show default`")
        SCAN_STATE["step"] = "discovery"; SCAN_STATE["progress"] = 10
        log(f"discovery on {lan['cidr']} via {lan['iface']}")
        now = datetime.now().isoformat(timespec="seconds")
        with db() as c:
            cur = c.execute("INSERT INTO scans(started_at,cidr,gateway,iface) VALUES(?,?,?,?)",
                            (now, lan["cidr"], lan["gateway"], lan["iface"]))
            scan_id = cur.lastrowid
        SCAN_STATE["scan_id"] = scan_id
        live = discover(lan["cidr"])
        log(f"discovery: {len(live)} hosts")

        # include self even if discovery missed it
        if lan["local_ip"] and lan["local_mac"] and \
           not any(h["ip"] == lan["local_ip"] for h in live):
            live.append({"ip": lan["local_ip"], "mac": lan["local_mac"], "rtt_ms": 0.0})

        # ----- force-include user-pinned static hosts (always tracked) -----
        # Stored under settings key "static_hosts" as a list of
        # {"ip":"192.168.1.50","label":"Home Server"}. They appear in every
        # scan even if unreachable from this host.
        for sh in (settings_get("static_hosts", []) or []):
            ip = sh.get("ip")
            try: ipaddress.ip_address(ip)
            except Exception: continue
            if any(x["ip"] == ip for x in live): continue
            reachable = False
            try:
                # try common L4 probe to confirm reachability
                for p in (22, 80, 443):
                    try:
                        with socket.create_connection((ip, p), timeout=1.0):
                            reachable = True; break
                    except Exception: pass
            except Exception: pass
            live.append({"ip": ip, "mac": mac_for_ip(ip), "rtt_ms": 0.0,
                         "_forced": True, "_unreachable": not reachable,
                         "_ep_name": sh.get("label") or "static",
                         "_ep_port": 0})
            log(f"static-host included {ip} ({'reachable' if reachable else 'UNREACHABLE'})")

        # ----- force-include configured AI endpoint IPs that ARP missed -----
        # If an Ollama/OpenClaw is configured but didn't show in ARP (e.g. host
        # not responding to ARP requests, in another VLAN bridged via L3, etc),
        # add it so its row still appears and gets probed.
        endpoint_ip_kind = {}  # ip -> kind
        for ep in get_endpoints():
            if not ep.get("enabled", True): continue
            try:
                h = urlparse(ep.get("url","")).hostname
                ipaddress.ip_address(h)  # only literal IPs; DNS names ignored
            except Exception:
                continue
            endpoint_ip_kind[h] = (ep.get("kind") or "ollama").lower()
            if not any(x["ip"] == h for x in live):
                # active TCP probe on the configured port; add the host
                # regardless of result so it's always visible in the list.
                ep_port = urlparse(ep.get("url","")).port or (11434 if endpoint_ip_kind[h]=="ollama" else 18789)
                reachable = False
                try:
                    with socket.create_connection((h, ep_port), timeout=2.0):
                        reachable = True
                except Exception:
                    pass
                live.append({"ip": h, "mac": mac_for_ip(h), "rtt_ms": 0.0,
                             "_forced": True, "_unreachable": not reachable,
                             "_ep_name": ep.get("name") or "",
                             "_ep_port": ep_port})
                if reachable:
                    log(f"force-included configured endpoint {h}:{ep_port} (not in ARP)")
                else:
                    log(f"force-included configured endpoint {h}:{ep_port} as UNREACHABLE placeholder")

        SCAN_STATE["step"] = "dns"; SCAN_STATE["progress"] = 35
        ips = [h["ip"] for h in live]
        with ThreadPoolExecutor(max_workers=32) as ex:
            names = list(ex.map(resolve_hostname, ips))
        for h, n in zip(live, names): h["hostname"] = n

        # ----- alias detection: same hostname => same physical host -----
        # Build hostname -> [ips] map (case-insensitive, short form). Generic
        # placeholders that the DNS resolver returns en masse for unknown hosts
        # are excluded so we don't draw a false multi-NIC group across them.
        GENERIC_HN = {"_gateway","gateway","localhost","unknown","router","local",""}
        alias_map = {}
        for h in live:
            short = (h.get("hostname") or "").split(".")[0].strip().lower()
            if not short or short in GENERIC_HN: continue
            alias_map.setdefault(short, []).append(h["ip"])
        # If 5+ IPs share a single hostname, that's almost certainly a DNS
        # default response, not a real multi-NIC box. Drop the group.
        alias_map = {k:v for k,v in alias_map.items() if 2 <= len(v) <= 4}
        for h in live:
            short = (h.get("hostname") or "").split(".")[0].strip().lower()
            if short and short in alias_map:
                h["aliases"] = [ip for ip in alias_map[short] if ip != h["ip"]]
            else:
                h["aliases"] = []

        SCAN_STATE["step"] = "ports"; SCAN_STATE["progress"] = 55
        # skip port-scan IPs for unreachable placeholders (they'd just time out)
        scan_ips = [h["ip"] for h in live if not h.get("_unreachable")]
        port_map = port_scan_light(scan_ips) if NMAP else {}

        # Probe candidate AI/agent ports per host
        SCAN_STATE["step"] = "ai-probe"; SCAN_STATE["progress"] = 75
        probes = {}  # ip -> {"ollama":bool/[models], "openclaw":dict|None}
        for h in live:
            ip = h["ip"]
            if h.get("_unreachable"):
                # tag the kind from settings but don't waste time probing
                continue
            ports = port_map.get(ip, [])
            pset = {p["port"] for p in ports}
            pr = {}
            # Always probe Ollama/OpenClaw on any host where the configured
            # endpoint matches this IP (handles cases where port scan missed it).
            ep_kind = endpoint_ip_kind.get(ip)
            if 11434 in pset or ep_kind == "ollama":
                models = probe_ollama(ip)
                pr["ollama"] = models if models is not None else False
            if 18789 in pset or ep_kind == "openclaw":
                pr["openclaw"] = probe_openclaw(ip)
            # Apply endpoint override: if user configured this IP as ollama/openclaw
            # but the probe failed (different bind interface, firewall, etc.),
            # still tag the host so it appears correctly in the UI.
            if ep_kind == "ollama" and not pr.get("ollama"):
                pr["ollama"] = "endpoint_override"
            if ep_kind == "openclaw" and not pr.get("openclaw"):
                pr["openclaw"] = "endpoint_override"
            if pr:
                probes[ip] = pr

        SCAN_STATE["step"] = "persist"; SCAN_STATE["progress"] = 85
        finished = datetime.now().isoformat(timespec="seconds")
        with db() as c:
            for h in live:
                mac = (h.get("mac") or "").upper()
                if not mac:
                    # synthesize from IP for hosts we cannot get a MAC for
                    mac = f"NOMAC-{h['ip']}"
                vendor = vendor_of(mac) if not mac.startswith("NOMAC-") else ""
                ports = port_map.get(h["ip"], [])
                pr = probes.get(h["ip"], {})
                dtype = infer_type(vendor, ports,
                                   is_gateway=(h["ip"] == lan["gateway"]),
                                   probed={"ollama": bool(pr.get("ollama")),
                                           "openclaw": bool(pr.get("openclaw"))})
                # build note: aliases + endpoint-tag indicator + status
                note_bits = []
                if h.get("_unreachable"):
                    note_bits.append(f"unreachable@{h.get('_ep_port','?')}")
                    # ensure dtype reflects configured kind even when probe didn't run
                    if endpoint_ip_kind.get(h["ip"]) == "ollama": dtype = "ollama"
                    elif endpoint_ip_kind.get(h["ip"]) == "openclaw": dtype = "openclaw"
                if h.get("aliases"):
                    note_bits.append("alias=" + ",".join(h["aliases"]))
                if pr.get("ollama") == "endpoint_override":
                    note_bits.append("ollama@endpoint(no-probe)")
                elif isinstance(pr.get("ollama"), list):
                    note_bits.append(f"ollama_models={len(pr['ollama'])}")
                if pr.get("openclaw") == "endpoint_override":
                    note_bits.append("openclaw@endpoint(no-probe)")
                if h.get("_forced"):
                    note_bits.append("force-included")
                if h.get("_ep_name"):
                    note_bits.append(f"endpoint={h['_ep_name']}")
                notes = " | ".join(note_bits)
                c.execute("""INSERT INTO hosts(mac,first_seen,last_seen,vendor,device_type,notes)
                             VALUES(?,?,?,?,?,?)
                             ON CONFLICT(mac) DO UPDATE SET
                               last_seen=excluded.last_seen,
                               vendor=COALESCE(NULLIF(excluded.vendor,''), hosts.vendor),
                               device_type=COALESCE(NULLIF(hosts.device_type_override,''), excluded.device_type),
                               notes=excluded.notes""",
                          (mac, finished, finished, vendor, dtype, notes))
                c.execute("""INSERT OR REPLACE INTO observations(scan_id,mac,ip,hostname,rtt_ms)
                             VALUES(?,?,?,?,?)""",
                          (scan_id, mac, h["ip"], h.get("hostname",""), h.get("rtt_ms",0.0)))
                for p in ports:
                    c.execute("""INSERT INTO ports(mac,port,proto,service,product,version,banner,last_seen)
                                 VALUES(?,?,?,?,?,?,?,?)
                                 ON CONFLICT(mac,port,proto) DO UPDATE SET
                                   service=excluded.service, product=excluded.product,
                                   version=excluded.version, last_seen=excluded.last_seen""",
                              (mac, p["port"], p["proto"], p["service"], p["product"], p["version"], "", finished))
            c.execute("UPDATE scans SET finished_at=?, host_count=? WHERE id=?",
                      (finished, len(live), scan_id))
            _record_scan_alerts(c, scan_id, finished)
        # persist discovered AI endpoints (for UI listing / quick-add)
        discovered = []
        for ip, pr in probes.items():
            if pr.get("ollama"):
                discovered.append({"ip": ip, "port": 11434, "kind": "ollama",
                                   "url": f"http://{ip}:11434",
                                   "models": pr["ollama"] if isinstance(pr["ollama"], list) else []})
            if pr.get("openclaw"):
                discovered.append({"ip": ip, "port": 18789, "kind": "openclaw",
                                   "url": f"http://{ip}:18789",
                                   "info": pr["openclaw"]})
        settings_set("discovered_ai", discovered)

        SCAN_STATE["step"] = "tailscale"; SCAN_STATE["progress"] = 95
        ts = tailscale_status()
        if ts:
            # collect all peers (self + remote) into a list for port-scanning
            all_peers = []
            self_obj = ts.get("Self") or {}
            self_ips = self_obj.get("TailscaleIPs") or []
            if self_ips:
                all_peers.append({
                    "tailscale_ip": self_ips[0], "hostname": self_obj.get("HostName",""),
                    "os": self_obj.get("OS",""), "online": True,
                    "dns_name": self_obj.get("DNSName",""), "key_expiry": self_obj.get("KeyExpiry",""),
                    "created": self_obj.get("Created",""),
                    "allowed_ips": self_obj.get("AllowedIPs",[]),
                    "capmap": self_obj.get("CapMap",{}),
                    "exit_node": 1 if self_obj.get("ExitNode") else 0,
                    "relay": self_obj.get("Relay",""), "user_id": str(self_obj.get("UserID","")),
                    "active": 1 if self_obj.get("Active") else 0,
                    "cur_addr": self_obj.get("CurAddr",""),
                })
            for peer in (ts.get("Peer") or {}).values():
                ts_ips = peer.get("TailscaleIPs") or []
                if not ts_ips: continue
                all_peers.append({
                    "tailscale_ip": ts_ips[0], "hostname": peer.get("HostName","") or "",
                    "os": peer.get("OS",""), "online": 1 if peer.get("Online") else 0,
                    "dns_name": peer.get("DNSName",""), "key_expiry": peer.get("KeyExpiry",""),
                    "created": peer.get("Created",""),
                    "allowed_ips": peer.get("AllowedIPs",[]),
                    "capmap": peer.get("CapMap",{}),
                    "exit_node": 1 if peer.get("ExitNode") else 0,
                    "relay": peer.get("Relay",""), "user_id": str(peer.get("UserID","")),
                    "active": 1 if peer.get("Active") else 0,
                    "cur_addr": peer.get("CurAddr",""),
                })
            # port-scan online remote peers over the mesh
            peer_ports = scan_tailscale_peers(all_peers)
            with db() as c:
                c.execute("DELETE FROM tailscale_peers")
                for p in all_peers:
                    ts_ip = p["tailscale_ip"]
                    matched = c.execute(
                        """SELECT mac FROM observations
                          WHERE hostname=? OR hostname LIKE ?
                          ORDER BY scan_id DESC LIMIT 1""",
                        (p["hostname"], f"{p['hostname']}.%")).fetchone()
                    matched_mac = matched["mac"] if matched else None
                    ports = peer_ports.get(ts_ip, [])
                    c.execute("""INSERT OR REPLACE INTO tailscale_peers
                                 (tailscale_ip,hostname,os,online,last_seen,matched_mac,
                                  dns_name,key_expiry,created,allowed_ips,tags,exit_node,relay,user_id,active,cur_addr,advertised_routes,ports_json)
                                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                              (ts_ip, p["hostname"], p["os"], p["online"], finished, matched_mac,
                               p["dns_name"], p["key_expiry"], p["created"],
                               json.dumps(p["allowed_ips"],default=str),
                               json.dumps(p["capmap"],default=str),
                               p["exit_node"], p["relay"], p["user_id"], p["active"],
                               p["cur_addr"],
                               json.dumps([ip for ip in p["allowed_ips"] if not ip.startswith("100.") and not ip.startswith("fd7a:") and ip not in ("0.0.0.0/0","::/0")],default=str),
                               json.dumps(ports,default=str)))
            log(f"tailscale peers updated ({len(all_peers)} peers, {sum(1 for v in peer_ports.values() if v)} with open ports)")
        SCAN_STATE.update({"running": False, "step": "done", "progress": 100,
                           "finished_at": finished})
        log(f"scan {scan_id} done: {len(live)} hosts")
    except Exception as e:
        log(f"scan error: {e}")
        SCAN_STATE.update({"running": False, "step": "error", "error": str(e),
                           "finished_at": datetime.now().isoformat(timespec="seconds")})

def run_full_scan(ip):
    with FULL_LOCK:
        FULL_SCANS[ip] = {"running": True, "ports": [], "error": None,
                          "started_at": datetime.now().isoformat(timespec="seconds")}
    try:
        ports = port_scan_full(ip)
        finished = datetime.now().isoformat(timespec="seconds")
        with db() as c:
            row = c.execute("""SELECT mac FROM observations WHERE ip=?
                               ORDER BY scan_id DESC LIMIT 1""", (ip,)).fetchone()
            if row:
                mac = row["mac"]
                for p in ports:
                    c.execute("""INSERT INTO ports(mac,port,proto,service,product,version,banner,last_seen)
                                 VALUES(?,?,?,?,?,?,?,?)
                                 ON CONFLICT(mac,port,proto) DO UPDATE SET
                                   service=excluded.service, product=excluded.product,
                                   version=excluded.version, last_seen=excluded.last_seen""",
                              (mac, p["port"], p["proto"], p["service"], p["product"], p["version"], "", finished))
        with FULL_LOCK:
            FULL_SCANS[ip].update({"running": False, "ports": ports, "finished_at": finished})
        log(f"full scan {ip}: {len(ports)} open ports")
    except Exception as e:
        log(f"full scan {ip} error: {e}")
        with FULL_LOCK:
            FULL_SCANS[ip].update({"running": False, "error": str(e)})

# --------------------------------------------------------------- queries -----

# --- staleness, randomized MACs, retention ---------------------------------
STALE_AFTER_DAYS = 30      # hosts not seen in this long are flagged, not deleted
OBS_RETENTION_DAYS = 90    # cap the noisy per-scan history; host records persist


def _age_days(iso_ts):
    """Days since an ISO timestamp, or None if unparseable/absent."""
    if not iso_ts:
        return None
    try:
        return (datetime.now() - datetime.fromisoformat(iso_ts)).days
    except Exception:
        return None


def is_random_mac(mac):
    """True if a MAC is locally-administered (randomized).

    A phone using MAC privacy generates a NEW random MAC each time, so such a
    host can never match again. Its record carries no durable identity and is
    safe to prune. Real hardware keeps a globally-unique OUI (bit 1 of the
    first octet clear).
    """
    if not mac or mac.startswith("NOMAC-"):
        return False
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except Exception:
        return False


def host_identity(mac, label):
    """Classify a host for retention/safety decisions."""
    return {
        "mac": mac,
        "label": (label or "").strip(),
        "randomized": is_random_mac(mac),
        "protected": bool((label or "").strip()),   # never auto-delete a named host
    }


def purge_hosts(older_than_days=60, randomized_only=False, dry_run=True):
    """Delete stale host records. Non-destructive by default (dry_run=True).

    Rules:
      - a host with a human label is NEVER removed (you named it on purpose)
      - randomized_only=True limits removal to MAC-privacy hosts, which carry
        no durable identity anyway
      - history (observations/ports) for removed hosts goes with them
    Returns the list of hosts that were (or would be) removed.
    """
    cutoff = (datetime.now() - timedelta(days=int(older_than_days))).isoformat(timespec="seconds")
    candidates = []
    with db() as c:
        for r in c.execute("SELECT mac, label, vendor, device_type, last_seen FROM hosts"):
            age = _age_days(r["last_seen"])
            if r["last_seen"] and r["last_seen"] >= cutoff:
                continue
            if (r["label"] or "").strip():
                continue                       # user-named host: keep, always
            if randomized_only and not is_random_mac(r["mac"]):
                continue
            candidates.append({"mac": r["mac"], "label": r["label"] or "",
                               "vendor": r["vendor"] or "",
                               "device_type": r["device_type"] or "",
                               "last_seen": r["last_seen"] or "",
                               "age_days": age, "randomized": is_random_mac(r["mac"])})
        if not dry_run:
            for h in candidates:
                c.execute("DELETE FROM ports WHERE mac=?", (h["mac"],))
                c.execute("DELETE FROM observations WHERE mac=?", (h["mac"],))
                c.execute("DELETE FROM tags WHERE mac=?", (h["mac"],))
                c.execute("DELETE FROM hosts WHERE mac=?", (h["mac"],))
            log(f"purge_hosts: removed {len(candidates)} hosts "
                f"(older_than={older_than_days}d randomized_only={randomized_only})")
    return candidates


def prune_observations(older_than_days=OBS_RETENTION_DAYS):
    """Drop old per-scan observation rows. Host records and labels persist."""
    keep_from = (datetime.now() - timedelta(days=int(older_than_days))).isoformat(timespec="seconds")
    with db() as c:
        n = c.execute("DELETE FROM observations WHERE scan_id IN "
                      "(SELECT id FROM scans WHERE started_at < ?)", (keep_from,)).rowcount
    if n:
        log(f"prune_observations: removed {n} rows older than {older_than_days}d")
    return n

def latest_payload():
    with db() as c:
        row = c.execute("SELECT id FROM scans WHERE finished_at IS NOT NULL "
                        "ORDER BY id DESC LIMIT 1").fetchone()
        if not row:
            return {"scan": None, "hosts": [], "tailscale": [],
                    "missing_endpoints": []}
        sid = row["id"]
        scan = dict(c.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone())
        # one-shot caches so the per-host loop below stays O(1) lookups
        _tags_cache = {}
        for r in c.execute("SELECT mac, tag FROM tags ORDER BY tag"):
            _tags_cache.setdefault(r[0], []).append(r[1])
        _prof_cache = {}
        for r in c.execute("SELECT * FROM profiles"):
            _prof_cache[r["mac"]] = dict(r)
        hosts = []
        cur_started = scan.get("started_at") or ""
        # find previous completed scan's started_at to tell apart "was up last
        # time, now down" (alarming) from "down for a long time" (stale).
        prev = c.execute("SELECT started_at FROM scans WHERE id<? "
                         "AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 1",
                         (sid,)).fetchone()
        prev_started = prev["started_at"] if prev else ""
        for r in c.execute("""SELECT o.ip, o.mac, o.hostname, h.vendor, h.device_type,
                                     h.device_type_override, h.trusted,
                                     h.first_seen, h.last_seen, h.notes, h.label
                              FROM observations o JOIN hosts h ON h.mac=o.mac
                              WHERE o.scan_id=? ORDER BY o.ip""", (sid,)):
            d = dict(r)
            d["trusted"] = bool(d.get("trusted"))
            d["device_type_override"] = (d.get("device_type_override") or "").strip()
            if d["device_type_override"]:
                d["device_type"] = d["device_type_override"]
            else:
                d["device_type"] = _infer_smart_type(
                    d.get("vendor"), d.get("hostname"), d.get("label"), d.get("device_type"))
            d["ports"] = []
            for p in c.execute(
                "SELECT port,proto,service,product,version,last_seen "
                "FROM ports WHERE mac=? ORDER BY port", (r["mac"],)):
                pd = dict(p)
                ls = pd.get("last_seen") or ""
                # status logic:
                #   open       — refreshed in this scan (ls >= current started)
                #   down       — was open last scan but NOT this scan (alarming)
                #   stale      — last seen in some older scan (informational)
                if ls >= cur_started:
                    pd["status"] = "open"
                elif prev_started and ls >= prev_started:
                    pd["status"] = "down"
                else:
                    pd["status"] = "stale"
                d["ports"].append(pd)
            # parse aliases / status out of notes
            aliases = []
            unreachable = False
            for part in (d.get("notes") or "").split("|"):
                part = part.strip()
                if part.startswith("alias="):
                    aliases = [x.strip() for x in part[6:].split(",") if x.strip()]
                if part.startswith("unreachable@"):
                    unreachable = True
            d["aliases"] = aliases
            # human-authored identity (keyed by MAC, so it survives IP changes)
            d["label"] = (d.get("label") or "").strip()
            d["tags"] = _tags_cache.get(d.get("mac"), [])
            # staleness: flag, never delete. Protected hosts are never auto-purged.
            _stale_days = get_retention()["stale_days"]
            _age = _age_days(d.get("last_seen"))
            d["age_days"] = _age
            d["stale"] = bool(_age is not None and _age >= _stale_days)
            d["randomized_mac"] = is_random_mac(d.get("mac") or "")
            d["endpoint_tagged"] = "@endpoint" in (d.get("notes") or "")
            d["unreachable"] = unreachable
            # hardware profile: stored (measured/human) merged over inferred
            _stored = _prof_cache.get(d.get("mac"))
            if _stored:
                _prof, _changed = profile_merge(profile_infer(d), _stored)
            else:
                _prof = profile_infer(d)
            d["profile"] = _prof
            # health: green = open ports alive; orange = ports exist but none open; red = unreachable/down
            open_ports = [p for p in d["ports"] if p.get("status") == "open"]
            down_ports = [p for p in d["ports"] if p.get("status") == "down"]
            if unreachable:
                d["health"] = "down"
            elif down_ports and not open_ports:
                d["health"] = "down"
            elif open_ports:
                d["health"] = "healthy"
            elif d["ports"]:
                d["health"] = "degraded"
            else:
                d["health"] = "unknown"
            hosts.append(d)
        peers = [dict(p) for p in c.execute(
            "SELECT * FROM tailscale_peers ORDER BY hostname")]
        # health for peers: green=online+cur_addr; orange=online but no cur_addr; red=offline
        for p in peers:
            # parse stored ports_json into a ports list
            try:
                p["ports"] = json.loads(p.get("ports_json") or "[]")
            except Exception:
                p["ports"] = []
            if not p.get("online"):
                p["health"] = "down"
            elif p.get("ports"):
                p["health"] = "healthy"
            elif p.get("cur_addr"):
                p["health"] = "healthy"
            else:
                p["health"] = "degraded"
        # endpoints with unreachable status in the latest scan (they ARE in the
        # host list — this is just a quick warning summary the UI can render)
        unreachable_eps = [{
            "ip": h["ip"], "hostname": h.get("hostname",""),
            "kind": h.get("device_type"), "notes": h.get("notes","")
        } for h in hosts if h.get("unreachable")]
        _stale_n = sum(1 for h in hosts if h.get("stale"))
        return {"scan": scan, "hosts": hosts, "tailscale": peers,
                "stale_count": _stale_n,
                "stale_after_days": get_retention()["stale_days"],
                "unreachable_endpoints": unreachable_eps,
                "missing_endpoints": []}  # kept for backward compat with older UI

def host_history(mac):
    with db() as c:
        rows = c.execute("""SELECT s.started_at, s.id AS scan_id, o.ip, o.hostname
                            FROM observations o JOIN scans s ON s.id=o.scan_id
                            WHERE o.mac=? ORDER BY s.id DESC LIMIT 500""",
                         (mac,)).fetchall()
        return [dict(r) for r in rows]

# ----------------------------------------------------------------- HTTP -----
# ------------------------------------------------- Sentinel alerts, activity, ping & WoL ----
def _record_scan_alerts(c, scan_id, ts):
    """Compare current scan against previous scan and emit Sentinel alerts for new MACs / IP changes."""
    prev = c.execute("SELECT id FROM scans WHERE id<? AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 1",
                     (scan_id,)).fetchone()
    if not prev:
        return
    prev_id = prev["id"]
    prev_obs = {r["mac"]: r["ip"] for r in c.execute(
        "SELECT mac, ip FROM observations WHERE scan_id=?", (prev_id,))}
    cur_obs = list(c.execute(
        """SELECT o.mac, o.ip, o.hostname, h.vendor, h.label, h.first_seen, h.trusted
           FROM observations o JOIN hosts h ON h.mac=o.mac WHERE o.scan_id=?""", (scan_id,)))
    new_alerts = []
    for r in cur_obs:
        mac = r["mac"]
        if mac.startswith("NOMAC-"):
            continue
        ip = r["ip"]
        name = (r["label"] or r["hostname"] or r["vendor"] or ip)
        if mac not in prev_obs and r["first_seen"] == ts and not r["trusted"]:
            summary = f"New device joined: {name} ({ip})"
            c.execute("""INSERT INTO alerts(ts, kind, mac, ip, summary, details, acknowledged)
                         VALUES(?,?,?,?,?,?,0)""",
                      (ts, "new_device", mac, ip, summary,
                       json.dumps({"vendor": r["vendor"] or "", "hostname": r["hostname"] or ""})))
            new_alerts.append(summary)
        elif mac in prev_obs and prev_obs[mac] != ip:
            summary = f"IP changed for {name}: {prev_obs[mac]} -> {ip}"
            c.execute("""INSERT INTO alerts(ts, kind, mac, ip, summary, details, acknowledged)
                         VALUES(?,?,?,?,?,?,0)""",
                      (ts, "ip_change", mac, ip, summary,
                       json.dumps({"old_ip": prev_obs[mac], "new_ip": ip})))
            new_alerts.append(summary)
    if new_alerts:
        threading.Thread(
            target=notify_alerts,
            args=("LanApp Sentinel Alert", "\n".join(f"- {s}" for s in new_alerts)),
            daemon=True,
        ).start()


def alerts_payload(unack_only=False):
    with db() as c:
        sql = "SELECT id, ts, kind, mac, ip, summary, details, acknowledged FROM alerts"
        if unack_only:
            sql += " WHERE acknowledged=0"
        sql += " ORDER BY id DESC LIMIT 100"
        rows = []
        for r in c.execute(sql):
            d = dict(r)
            d["acknowledged"] = bool(d["acknowledged"])
            try:
                d["details"] = json.loads(d["details"]) if d.get("details") else {}
            except Exception:
                d["details"] = {}
            rows.append(d)
        return {"ok": True, "count": len(rows), "alerts": rows}


def activity_payload():
    """Return Sentinel alerts + recent LAN changes (new hosts, IP moves, recently closed ports)."""
    with db() as c:
        al = alerts_payload(unack_only=False)["alerts"]
        unack = sum(1 for a in al if not a["acknowledged"])
        changes = []

        # 1. Recent hosts first seen in the last 7 days
        cutoff = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S")
        for r in c.execute("""SELECT h.mac, h.first_seen, h.vendor, h.label, h.device_type,
                                     (SELECT ip FROM observations o WHERE o.mac=h.mac ORDER BY scan_id DESC LIMIT 1) ip,
                                     (SELECT hostname FROM observations o WHERE o.mac=h.mac ORDER BY scan_id DESC LIMIT 1) hostname
                              FROM hosts h WHERE h.first_seen >= ?
                              ORDER BY h.first_seen DESC LIMIT 15""", (cutoff,)):
            if (r["mac"] or "").startswith("NOMAC-"):
                continue
            name = r["label"] or r["hostname"] or r["vendor"] or r["ip"] or r["mac"]
            changes.append({
                "ts": r["first_seen"], "kind": "new_device", "mac": r["mac"], "ip": r["ip"] or "",
                "summary": f"First seen: {name} ({r['ip'] or r['mac']})"
            })

        # 2. Recent IP moves across last 10 scans
        scans = [r["id"] for r in c.execute(
            "SELECT id FROM scans WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 10")]
        if len(scans) >= 2:
            obs = list(c.execute(f"""SELECT o.scan_id, s.started_at, o.mac, o.ip, h.label, o.hostname
                                     FROM observations o
                                     JOIN scans s ON s.id=o.scan_id
                                     JOIN hosts h ON h.mac=o.mac
                                     WHERE o.scan_id IN ({','.join('?'*len(scans))})
                                     ORDER BY o.mac, o.scan_id ASC""", scans))
            last_ip = {}
            for r in obs:
                m = r["mac"]
                if m in last_ip and last_ip[m] != r["ip"]:
                    nm = r["label"] or r["hostname"] or m
                    changes.append({
                        "ts": r["started_at"], "kind": "ip_change", "mac": m, "ip": r["ip"],
                        "summary": f"IP moved for {nm}: {last_ip[m]} -> {r['ip']}"
                    })
                last_ip[m] = r["ip"]

        # 3. Recently closed ports (open in prev scan, closed in latest scan)
        if len(scans) >= 2:
            cur_s = c.execute("SELECT started_at FROM scans WHERE id=?", (scans[0],)).fetchone()
            prv_s = c.execute("SELECT started_at FROM scans WHERE id=?", (scans[1],)).fetchone()
            if cur_s and prv_s:
                for r in c.execute("""SELECT p.mac, p.port, p.proto, p.service, p.last_seen, h.label,
                                             (SELECT ip FROM observations o WHERE o.mac=p.mac ORDER BY scan_id DESC LIMIT 1) ip
                                      FROM ports p JOIN hosts h ON h.mac=p.mac
                                      WHERE p.last_seen >= ? AND p.last_seen < ?
                                      ORDER BY p.last_seen DESC LIMIT 15""",
                                   (prv_s["started_at"], cur_s["started_at"])):
                    nm = r["label"] or r["ip"] or r["mac"]
                    changes.append({
                        "ts": r["last_seen"], "kind": "port_down", "mac": r["mac"], "ip": r["ip"] or "",
                        "summary": f"Port {r['port']}/{r['proto']} ({r['service'] or '?'}) closed on {nm}"
                    })

        changes.sort(key=lambda x: x.get("ts") or "", reverse=True)
        return {"ok": True, "unack_count": unack, "alerts": al[:30], "changes": changes[:25]}


def ping_host(ip):
    """Run a bounded 3-packet ICMP ping and return reachability + RTT stats."""
    try:
        addr = str(ipaddress.ip_address(ip))
    except Exception:
        return {"ok": False, "error": "Invalid IP address"}
    try:
        proc = subprocess.run(
            ["ping", "-c", "3", "-W", "1", "-i", "0.2", addr],
            capture_output=True, text=True, timeout=6
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        loss_m = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", out)
        rtt_m = re.search(r"min/avg/max/(?:mdev|stddev)\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)", out)
        loss = float(loss_m.group(1)) if loss_m else (0.0 if proc.returncode == 0 else 100.0)
        return {
            "ok": True,
            "ip": addr,
            "reachable": proc.returncode == 0,
            "loss_pct": loss,
            "min_ms": float(rtt_m.group(1)) if rtt_m else None,
            "avg_ms": float(rtt_m.group(2)) if rtt_m else None,
            "max_ms": float(rtt_m.group(3)) if rtt_m else None,
        }
    except Exception as e:
        return {"ok": False, "ip": addr, "error": str(e)}


def send_wol(mac):
    """Send a Wake-on-LAN UDP magic packet to the given MAC address."""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(cleaned) != 12:
        return {"ok": False, "error": "Invalid MAC address"}
    try:
        packet = b"\xff" * 6 + bytes.fromhex(cleaned) * 16
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.sendto(packet, ("255.255.255.255", 9))
            lan = detect_lan()
            if lan.get("cidr"):
                try:
                    bcast = str(ipaddress.ip_network(lan["cidr"], strict=False).broadcast_address)
                    if bcast != "255.255.255.255":
                        s.sendto(packet, (bcast, 9))
                except Exception:
                    pass
        return {"ok": True, "mac": mac.upper(), "sent": True}
    except Exception as e:
        return {"ok": False, "error": str(e)}


# ------------------------------------------------- Sentinel: Scheduler, SMTP, Hygiene, MCP ----
def get_schedule():
    today = datetime.utcnow().strftime("%Y-%m-%d")
    s = settings_get("scan_schedule", {}) or {}
    mode = s.get("mode") if s.get("mode") in ("manual", "interval", "randomized") else "manual"
    interval = max(10, min(1440, int(s.get("interval_minutes") or 180)))
    max_day = max(1, min(48, int(s.get("max_per_day") or 8)))
    runs_date = s.get("runs_date") or today
    runs_today = int(s.get("runs_today") or 0) if runs_date == today else 0
    next_ts = int(s.get("next_run_ts") or 0)
    return {
        "mode": mode, "interval_minutes": interval, "max_per_day": max_day,
        "next_run_ts": next_ts, "runs_today": runs_today, "runs_date": today,
    }


def _compute_next_run(s):
    now = int(time.time())
    if s["mode"] == "manual":
        return 0
    if s["mode"] == "interval":
        return now + s["interval_minutes"] * 60
    # randomized: spread across the day up to max_per_day
    avg_min = max(20, int(1440 / max(1, s["max_per_day"])))
    lo = max(15, int(avg_min * 0.5))
    hi = max(lo + 10, int(avg_min * 1.4))
    return now + random.randint(lo, hi) * 60


def set_schedule(patch):
    cur = get_schedule()
    if isinstance(patch, dict):
        if patch.get("mode") in ("manual", "interval", "randomized"):
            cur["mode"] = patch["mode"]
        if patch.get("interval_minutes") is not None:
            try: cur["interval_minutes"] = max(10, min(1440, int(patch["interval_minutes"])))
            except Exception: pass
        if patch.get("max_per_day") is not None:
            try: cur["max_per_day"] = max(1, min(48, int(patch["max_per_day"])))
            except Exception: pass
    cur["next_run_ts"] = _compute_next_run(cur)
    settings_set("scan_schedule", cur)
    return cur


def _scheduler_loop():
    while True:
        time.sleep(30)
        try:
            s = get_schedule()
            if s["mode"] == "manual":
                continue
            now = int(time.time())
            if s["next_run_ts"] == 0:
                s["next_run_ts"] = _compute_next_run(s)
                settings_set("scan_schedule", s)
                continue
            if now >= s["next_run_ts"] and not SCAN_STATE.get("running"):
                if s["mode"] == "randomized" and s["runs_today"] >= s["max_per_day"]:
                    # wait until next UTC day
                    s["next_run_ts"] = now + 3600
                    settings_set("scan_schedule", s)
                    continue
                s["runs_today"] += 1
                s["next_run_ts"] = _compute_next_run(s)
                settings_set("scan_schedule", s)
                log(f"scheduler: triggering {s['mode']} scan (run #{s['runs_today']} today)")
                threading.Thread(target=run_scan, daemon=True).start()
        except Exception as e:
            log(f"scheduler error: {e}")


def get_smtp(include_secret=False):
    raw = settings_get("smtp_config", {}) or {}
    cfg = {
        "enabled": bool(raw.get("enabled")),
        "host": (raw.get("host") or "").strip(),
        "port": int(raw.get("port") or 587),
        "security": raw.get("security") if raw.get("security") in ("starttls", "ssl", "none") else "starttls",
        "username": (raw.get("username") or "").strip(),
        "password": (raw.get("password") or "") if include_secret else "",
        "has_password": bool(raw.get("password")),
        "from_addr": (raw.get("from_addr") or "").strip(),
        "to_addrs": (raw.get("to_addrs") or "").strip(),
        "webhook_url": (raw.get("webhook_url") or "").strip(),
    }
    return cfg


def set_smtp(patch):
    cur = get_smtp(include_secret=True)
    if isinstance(patch, dict):
        for k in ("host", "username", "from_addr", "to_addrs", "webhook_url"):
            if k in patch and patch[k] is not None:
                cur[k] = str(patch[k]).strip()
        if "enabled" in patch:
            cur["enabled"] = bool(patch["enabled"])
        if "port" in patch and patch["port"] is not None:
            try: cur["port"] = max(1, min(65535, int(patch["port"])))
            except Exception: pass
        if patch.get("security") in ("starttls", "ssl", "none"):
            cur["security"] = patch["security"]
        if patch.get("clear_password"):
            cur["password"] = ""
        elif patch.get("password"):
            cur["password"] = str(patch["password"])
    cur.pop("has_password", None)
    settings_set("smtp_config", cur)
    return get_smtp(include_secret=False)


def notify_alerts(subject, body, force=False):
    cfg = get_smtp(include_secret=True)
    if not force and not cfg["enabled"]:
        return {"ok": False, "error": "Notifications disabled"}
    res = {"ok": True, "sent_email": False, "sent_webhook": False, "errors": []}
    # Email via SMTP
    if cfg["host"] and cfg["to_addrs"]:
        try:
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = cfg["from_addr"] or cfg["username"] or "lanapp@localhost"
            msg["To"] = cfg["to_addrs"]
            msg.set_content(body)
            if cfg["security"] == "ssl":
                srv = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=20, context=ssl.create_default_context())
            else:
                srv = smtplib.SMTP(cfg["host"], cfg["port"], timeout=20)
                if cfg["security"] == "starttls":
                    srv.starttls(context=ssl.create_default_context())
            with srv:
                if cfg["username"] and cfg["password"]:
                    srv.login(cfg["username"], cfg["password"])
                srv.send_message(msg)
            res["sent_email"] = True
        except Exception as e:
            res["errors"].append(f"SMTP: {e}")
    # Optional Webhook POST
    if cfg["webhook_url"]:
        try:
            payload = json.dumps({"title": subject, "message": body, "source": f"LanApp v{VERSION}"}).encode()
            req = urllib.request.Request(
                cfg["webhook_url"], data=payload,
                headers={"Content-Type": "application/json", "User-Agent": f"LanApp/{VERSION}"}
            )
            with urllib.request.urlopen(req, timeout=15) as r:
                r.read()
            res["sent_webhook"] = True
        except Exception as e:
            res["errors"].append(f"Webhook: {e}")
    if not res["sent_email"] and not res["sent_webhook"]:
        res["ok"] = False
        if not res["errors"]:
            res["errors"].append("Configure SMTP host/recipients or a webhook URL first")
    elif res["errors"]:
        res["ok"] = False
    res["error"] = "; ".join(res["errors"])
    return res


HYGIENE_LOCK = threading.Lock()
HYGIENE_STATE = {
    "state": "idle",
    "started_at": None,
    "finished_at": None,
    "last_start_ts": 0,
    "duration_sec": 30,
    "cooldown_sec": 60,
    "findings": [],
    "packets_inspected": 0,
    "error": "",
    "proc": None,
}

HYGIENE_RULES = [
    ("http_basic_auth", re.compile(r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]{6,})", re.I)),
    ("http_bearer_token", re.compile(r"Authorization:\s*Bearer\s+([A-Za-z0-9._\-]{8,})", re.I)),
    ("http_api_key_hdr", re.compile(r"X-API-Key:\s*([^\s\r\n]{6,})", re.I)),
    ("plaintext_password_param", re.compile(r"(?:^|[&?\s])(?:password|passwd|pwd)=([^&\s\r\n]{4,})", re.I)),
    ("plaintext_token_param", re.compile(r"(?:^|[&?\s])(?:api_key|apikey|token|secret)=([^&\s\r\n]{6,})", re.I)),
]


def _redact_secret(val):
    s = str(val or "")
    if len(s) <= 4:
        return "****"
    return s[:2] + "****" + s[-2:]


def _hygiene_worker():
    tcpdump = shutil.which("tcpdump")
    if not tcpdump:
        with HYGIENE_LOCK:
            HYGIENE_STATE["state"] = "idle"
            HYGIENE_STATE["error"] = "tcpdump not installed on host"
            HYGIENE_STATE["finished_at"] = now_iso()
        return
    cmd = [
        tcpdump, "-i", "any", "-nn", "-A", "-s", "1500", "-l",
        "tcp and (port 80 or port 8080 or port 8000 or port 8081 or port 3000 or port 5000)"
    ]
    seen_keys = set()
    findings = []
    pkts = 0
    cur_src, cur_dst, cur_port = "", "", 80
    hdr_re = re.compile(r"IP\s+(\d+\.\d+\.\d+\.\d+)\.(\d+)\s+>\s+(\d+\.\d+\.\d+\.\d+)\.(\d+):")
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        with HYGIENE_LOCK:
            HYGIENE_STATE["proc"] = proc
        deadline = time.time() + HYGIENE_STATE["duration_sec"]
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            line = proc.stdout.readline() if proc.stdout else ""
            if not line:
                time.sleep(0.05)
                continue
            hm = hdr_re.search(line)
            if hm:
                pkts += 1
                cur_src, cur_dst, cur_port = hm.group(1), hm.group(3), int(hm.group(4))
                continue
            for rule_name, rx in HYGIENE_RULES:
                m = rx.search(line)
                if m:
                    redacted = _redact_secret(m.group(1))
                    key = (rule_name, cur_src, cur_dst, cur_port)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        f = {
                            "ts": now_iso(), "rule": rule_name,
                            "src_ip": cur_src, "dst_ip": cur_dst, "port": cur_port,
                            "redacted": redacted,
                        }
                        findings.append(f)
                        with HYGIENE_LOCK:
                            HYGIENE_STATE["findings"] = list(findings)
        if proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=2)
            except Exception: proc.kill()
    except Exception as e:
        with HYGIENE_LOCK:
            HYGIENE_STATE["error"] = str(e)
    finally:
        with HYGIENE_LOCK:
            HYGIENE_STATE["state"] = "idle"
            HYGIENE_STATE["proc"] = None
            HYGIENE_STATE["packets_inspected"] = pkts
            HYGIENE_STATE["findings"] = findings
            HYGIENE_STATE["finished_at"] = now_iso()
        if findings:
            with db() as c:
                for f in findings:
                    c.execute("""INSERT INTO alerts(ts, kind, mac, ip, summary, details, acknowledged)
                                 VALUES(?,?,?,?,?,?,0)""",
                              (f["ts"], "leak", "", f["dst_ip"] or f["src_ip"],
                               f"Plaintext HTTP hygiene finding ({f['rule']}) on {f['dst_ip']}:{f['port']}",
                               json.dumps({"rule": f["rule"], "src_ip": f["src_ip"], "dst_ip": f["dst_ip"],
                                           "port": f["port"], "match": f["redacted"]})))


def hygiene_control(action="status"):
    act = (action or "status").strip().lower()
    with HYGIENE_LOCK:
        if act == "start":
            if HYGIENE_STATE["state"] == "running":
                return (200, _hygiene_public())
            since = time.time() - HYGIENE_STATE["last_start_ts"]
            if HYGIENE_STATE["last_start_ts"] and since < HYGIENE_STATE["cooldown_sec"]:
                retry = int(HYGIENE_STATE["cooldown_sec"] - since) + 1
                return (429, {"ok": False, "error": f"Cooldown active; retry in {retry}s", "retry_after": retry})
            HYGIENE_STATE["state"] = "running"
            HYGIENE_STATE["started_at"] = now_iso()
            HYGIENE_STATE["finished_at"] = None
            HYGIENE_STATE["last_start_ts"] = time.time()
            HYGIENE_STATE["findings"] = []
            HYGIENE_STATE["packets_inspected"] = 0
            HYGIENE_STATE["error"] = ""
            threading.Thread(target=_hygiene_worker, daemon=True).start()
            return (200, _hygiene_public())
        if act == "stop":
            proc = HYGIENE_STATE.get("proc")
            if proc and proc.poll() is None:
                try: proc.terminate()
                except Exception: pass
            HYGIENE_STATE["state"] = "idle"
            return (200, _hygiene_public())
        return (200, _hygiene_public())


def _hygiene_public():
    return {
        "ok": True,
        "state": HYGIENE_STATE["state"],
        "started_at": HYGIENE_STATE["started_at"],
        "finished_at": HYGIENE_STATE["finished_at"],
        "duration_sec": HYGIENE_STATE["duration_sec"],
        "packets_inspected": HYGIENE_STATE["packets_inspected"],
        "findings": HYGIENE_STATE["findings"],
        "error": HYGIENE_STATE["error"],
    }


def get_mcp_config(include_key=False):
    raw = settings_get("mcp_config", {}) or {}
    key = raw.get("api_key") or ""
    return {
        "require_auth": bool(raw.get("require_auth")),
        "has_key": bool(key),
        "api_key": key if include_key else "",
        "endpoint": "/mcp",
        "tools_count": len(CURATED_TOOLS),
    }


def handle_mcp_jsonrpc(req_obj, headers):
    """Streamable HTTP JSON-RPC 2.0 MCP server exposing all LanApp + Sentinel tools."""
    cfg = get_mcp_config(include_key=True)
    if cfg["require_auth"] and cfg["api_key"]:
        provided = (headers.get("X-API-Key") or "").strip()
        if not provided:
            auth = (headers.get("Authorization") or "").strip()
            if auth.lower().startswith("bearer "):
                provided = auth[7:].strip()
        if not provided or not secrets.compare_digest(provided, cfg["api_key"]):
            return (401, {"jsonrpc": "2.0", "id": req_obj.get("id"),
                          "error": {"code": -32001, "message": "Unauthorized: invalid or missing API key"}})

    rid = req_obj.get("id")
    method = req_obj.get("method") or ""
    params = req_obj.get("params") or {}

    if method == "initialize":
        return (200, {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "lanapp", "version": VERSION},
        }})
    if method == "notifications/initialized":
        return (200, {"jsonrpc": "2.0", "id": rid, "result": {}})
    if method == "ping":
        return (200, {"jsonrpc": "2.0", "id": rid, "result": {}})
    if method == "tools/list":
        tools = []
        for t in CURATED_TOOLS:
            fn = t["function"]
            tools.append({
                "name": fn["name"],
                "description": fn["description"],
                "inputSchema": fn["parameters"],
            })
        return (200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}})
    if method == "tools/call":
        tname = params.get("name") or ""
        targs = params.get("arguments") or {}
        fn = AGENT_TOOL_FUNCS.get(tname)
        if not fn:
            return (200, {"jsonrpc": "2.0", "id": rid,
                          "error": {"code": -32602, "message": f"Unknown tool: {tname}"}})
        try:
            res = fn(targs)
            return (200, {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": str(res)}],
            }})
        except Exception as e:
            return (200, {"jsonrpc": "2.0", "id": rid, "result": {
                "isError": True,
                "content": [{"type": "text", "text": f"Tool error: {e}"}],
            }})
    return (200, {"jsonrpc": "2.0", "id": rid,
                  "error": {"code": -32601, "message": f"Method not found: {method}"}})


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # silence default per-request log

    def _send(self, status, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, default=str).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        p = u.path
        if p in ("/", "/index.html", "/LanApplication.html"):
            return self._send(200, INDEX_HTML, "text/html; charset=utf-8")
        if p == "/api/version":
            _lan = detect_lan()
            return self._send(200, {"version": VERSION,
                                    "location": _lan.get("location", ""),
                                    "isp": _lan.get("isp", ""),
                                    "nmap": bool(NMAP),
                                    "tailscale": bool(TAILSCALE_BIN),
                                    "root": os.geteuid() == 0,
                                    "retention": get_retention()})
        if p == "/api/lan":
            return self._send(200, detect_lan())
        if p == "/api/hosts":
            return self._send(200, latest_payload())
        if p == "/api/activity":
            return self._send(200, activity_payload())
        if p == "/api/alerts":
            unack = "unack=1" in (u.query or "")
            return self._send(200, alerts_payload(unack_only=unack))
        if p == "/api/schedule":
            return self._send(200, {"ok": True, "schedule": get_schedule()})
        if p == "/api/smtp":
            return self._send(200, {"ok": True, "smtp": get_smtp(include_secret=False)})
        if p == "/api/hygiene":
            code, payload = hygiene_control("status")
            return self._send(code, payload)
        if p == "/api/mcp_info":
            return self._send(200, {"ok": True, "mcp": get_mcp_config(include_key=False)})
        if p == "/api/profiles":
            return self._send(200, profiles_payload())
        if p.startswith("/api/mac/"):
            mac = p.split("/api/mac/", 1)[1].split("?")[0].strip()
            return self._send(200, mac_lookup(mac))
        if p.startswith("/api/profiles/") and p.count("/") == 3:
            mac = p.split("/api/profiles/", 1)[1].strip().upper()
            with db() as c:
                prof = profile_get(c, mac)
            if not prof:
                return self._send(404, {"error": "no profile for that MAC"})
            return self._send(200, prof)
        if p == "/api/scan/status":
            return self._send(200, SCAN_STATE)
        if p.startswith("/api/history/"):
            mac = p.split("/api/history/",1)[1]
            return self._send(200, host_history(mac))
        if p.startswith("/api/portscan/"):
            ip = p.split("/api/portscan/",1)[1]
            with FULL_LOCK:
                state = FULL_SCANS.get(ip, {"running": False, "ports": []})
            return self._send(200, state)
        if p == "/api/settings":
            return self._send(200, {
                "endpoints": get_endpoints(),
                "discovered": settings_get("discovered_ai", []) or [],
                "static_hosts": settings_get("static_hosts", []) or [],
                "retention": get_retention(),
            })
        if p.startswith("/api/ask/port/"):
            try:
                port = int(p.split("/api/ask/port/",1)[1].split("?",1)[0])
            except Exception:
                return self._send(400, {"error":"bad port"})
            force = "force=1" in (u.query or "")
            return self._send(200, describe_port(port, force_ai=force))
        if p == "/api/stale":
            # PREVIEW ONLY. Never deletes. Query: ?days=60&randomized_only=1
            qs = dict(x.split("=",1) for x in (u.query or "").split("&") if "=" in x)
            try:
                days = int(qs.get("days", 60))
            except Exception:
                days = 60
            ronly = qs.get("randomized_only","0") in ("1","true","yes")
            return self._send(200, {"days": days, "randomized_only": ronly,
                                    "candidates": purge_hosts(days, ronly, dry_run=True)})
        if p == "/api/tags":
            with db() as c:
                rows = c.execute("""SELECT t.tag, COUNT(*) n FROM tags t
                                    GROUP BY t.tag ORDER BY t.tag""").fetchall()
                return self._send(200, [{"tag": r[0], "count": r[1]} for r in rows])
        if p == "/api/models":
            # list models from all enabled endpoints, ollama AND openclaw
            out = []
            for e in get_endpoints():
                if not e.get("enabled", True): continue
                u = (e.get("url") or "").rstrip("/")
                kind = (e.get("kind") or "ollama").lower()
                try:
                    models = _list_models(u, kind, timeout=4.0)
                    out.append({"name": e.get("name"), "url": u, "kind": kind, "models": models})
                except Exception as ex:
                    out.append({"name": e.get("name"), "url": u, "kind": kind, "error": str(ex)})
            return self._send(200, out)
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        p = u.path
        if p == "/api/profiles":
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e:
                return self._send(400, {"error": f"bad json: {e}"})
            mac = (body.get("mac") or "").strip().upper()
            if not mac:
                return self._send(400, {"error": "mac required"})
            fields = {k: body[k] for k in PROFILE_FIELDS if k in body}
            with db() as c:
                cur = profile_get(c, mac) or {"mac": mac}
                cur.update(fields)
                if not fields.get("source"):
                    cur["source"] = cur.get("source") or "manual"
                profile_save(c, mac, cur)
                saved = profile_get(c, mac)
            return self._send(200, {"ok": True, "profile": saved})
        if p == "/api/profiles/enrich":
            length = int(self.headers.get("Content-Length", "0"))
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e:
                return self._send(400, {"error": f"bad json: {e}"})
            mac = (body.get("mac") or "").strip().upper()
            ip = (body.get("ip") or "").strip()
            user = (body.get("user") or "").strip() or None
            with db() as c:
                if not mac:
                    mac = _resolve_mac(c, None, ip) or ""
                if not mac:
                    return self._send(400, {"error": "need mac or known ip"})
                hrow = c.execute("SELECT * FROM hosts WHERE mac=?", (mac,)).fetchone()
                host = dict(hrow) if hrow else {"mac": mac}
                host["ports"] = [dict(p) for p in c.execute(
                    "SELECT port,proto,service,product,version FROM ports WHERE mac=?",
                    (mac,))]
                host["vendor"] = host.get("vendor") or vendor_of(mac)
                if ip:
                    host["ip"] = ip
                elif not host.get("ip"):
                    r = c.execute("SELECT ip FROM observations WHERE mac=? "
                                  "ORDER BY scan_id DESC LIMIT 1", (mac,)).fetchone()
                    host["ip"] = r[0] if r else ""
                existing = profile_get(c, mac)
            base, _ = profile_merge(profile_infer(host), existing)
            out = {"mac": mac, "ip": host.get("ip"),
                   "inferred": profile_infer(host), "steps": []}

            # ---- tier 2: direct SSH probe (measured facts) ----
            tgt_ip = host.get("ip")
            if tgt_ip and not mac.startswith("NOMAC-"):
                users = [user] if user else []
                env_u = (os.environ.get("LANAPP_SSH_USER") or "").strip()
                default_users = ([env_u] if env_u else []) + ["pi", "root", "ubuntu", "admin"]
                users += [u for u in default_users if u not in users]
                raw = None
                for u in users:
                    raw = _ssh_probe(tgt_ip, u)
                    out["steps"].append(f"ssh {u}@{tgt_ip}: " + ("ok" if raw else "failed"))
                    if raw:
                        out["ssh_user"] = u
                        break
                if raw:
                    measured = profile_from_scan(raw)
                    out["measured"] = measured
                    base, changed = profile_merge(base, measured)
                    out["changed"] = changed
                else:
                    out["steps"].append("scan layer: no SSH user worked (key auth only)")
            else:
                out["steps"].append("scan layer skipped: no IP / NOMAC placeholder")

            # ---- MAC identity: local OUI table, AI only if unknown/randomized ----
            ml = mac_lookup(mac, base.get("board"))
            out["mac_lookup"] = ml
            out["steps"].append(
                f"mac: {ml['source']}" + (f" -> {ml['vendor']}" if ml.get("vendor") else ""))
            if ml.get("vendor") and ml["source"] in ("oui", "ai"):
                base["board"] = base.get("board") or ml["vendor"]
                if not base.get("confidence") or base.get("confidence") == "low":
                    base["confidence"] = "medium" if ml["source"] == "oui" else "low"
            if ml.get("note") and not base.get("notes"):
                base["notes"] = ml["note"]
            if out.get("measured"):
                base["confidence"] = "high"
            with db() as c:
                profile_save(c, mac, base)
            out["profile"] = base
            out["ok"] = True
            return self._send(200, out)
        if p == "/api/scan":
            if SCAN_STATE["running"]:
                return self._send(409, {"error": "scan already running"})
            threading.Thread(target=run_scan, daemon=True).start()
            return self._send(202, {"status": "started"})
        if p.startswith("/api/portscan/"):
            ip = p.split("/api/portscan/",1)[1]
            try: ipaddress.ip_address(ip)
            except: return self._send(400, {"error": "bad ip"})
            with FULL_LOCK:
                cur = FULL_SCANS.get(ip)
                if cur and cur.get("running"):
                    return self._send(409, {"error": "scan already running for this host"})
            threading.Thread(target=run_full_scan, args=(ip,), daemon=True).start()
            return self._send(202, {"status": "started"})
        if p == "/api/settings":
            length = int(self.headers.get("Content-Length","0"))
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e:
                return self._send(400, {"error": f"bad json: {e}"})
            eps = body.get("endpoints")
            if isinstance(eps, list):
                # ensure exactly one default
                has_default = any(e.get("default") for e in eps)
                if not has_default and eps:
                    eps[0]["default"] = True
                set_endpoints(eps)
            sh = body.get("static_hosts")
            if isinstance(sh, list):
                cleaned = []
                for item in sh:
                    if not isinstance(item, dict): continue
                    ip = (item.get("ip") or "").strip()
                    try: ipaddress.ip_address(ip)
                    except Exception: continue
                    cleaned.append({"ip": ip, "label": (item.get("label") or "").strip()})
                settings_set("static_hosts", cleaned)
            ret = body.get("retention")
            if isinstance(ret, dict):
                set_retention(ret)
            return self._send(200, {"endpoints": get_endpoints(),
                                    "static_hosts": settings_get("static_hosts", []) or [],
                                    "retention": get_retention()})
        if p == "/api/stale/purge":
            length = int(self.headers.get("Content-Length","0"))
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e:
                return self._send(400, {"error": f"bad json: {e}"})
            if body.get("confirm") is not True:
                return self._send(400, {"error": "refusing to delete without confirm:true",
                                        "hint": "GET /api/stale first to preview"})
            try:
                days = int(body.get("days", 60))
            except Exception:
                days = 60
            ronly = bool(body.get("randomized_only", False))
            removed = purge_hosts(days, ronly, dry_run=False)
            return self._send(200, {"ok": True, "removed": len(removed),
                                    "days": days, "randomized_only": ronly,
                                    "hosts": removed})
        if p == "/api/observations/prune":
            length = int(self.headers.get("Content-Length","0"))
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception:
                body = {}
            if body.get("confirm") is not True:
                return self._send(400, {"error": "refusing without confirm:true"})
            default_obs = get_retention()["obs_days"]
            try:
                days = int(body.get("days", default_obs))
            except Exception:
                days = default_obs
            return self._send(200, {"ok": True, "removed": prune_observations(days),
                                    "days": days})
        if p == "/api/hosts/tag":
            length = int(self.headers.get("Content-Length","0"))
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e:
                return self._send(400, {"error": f"bad json: {e}"})
            mac = (body.get("mac") or "").strip() or None
            ip  = (body.get("ip") or "").strip() or None
            if not mac and not ip:
                return self._send(400, {"error": "need mac or ip"})
            label = body.get("label")
            tags  = body.get("tags")
            dtype = body.get("device_type")
            trusted = body.get("trusted")
            if label is None and tags is None and dtype is None and trusted is None:
                return self._send(400, {"error": "need label, tags, device_type, or trusted"})
            if not isinstance(tags, (list, type(None))):
                return self._send(400, {"error": "tags must be a list"})
            try:
                res = set_label(mac=mac, ip=ip, label=label, tags=tags,
                                device_type=dtype, trusted=trusted)
            except Exception as e:
                return self._send(500, {"error": str(e)})
            if res is None:
                return self._send(404, {"error": "host not found for that mac/ip"})
            return self._send(200, {"ok": True, "host": res})
        if p == "/api/alerts/ack":
            length = int(self.headers.get("Content-Length","0"))
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e:
                return self._send(400, {"error": f"bad json: {e}"})
            with db() as c:
                if body.get("all"):
                    c.execute("UPDATE alerts SET acknowledged=1 WHERE acknowledged=0")
                elif body.get("id") is not None:
                    c.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (int(body["id"]),))
                else:
                    return self._send(400, {"error": "provide id or all:true"})
            return self._send(200, {"ok": True})
        if p == "/api/schedule":
            length = int(self.headers.get("Content-Length","0"))
            try: body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e: return self._send(400, {"error": f"bad json: {e}"})
            return self._send(200, {"ok": True, "schedule": set_schedule(body)})
        if p == "/api/smtp":
            length = int(self.headers.get("Content-Length","0"))
            try: body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e: return self._send(400, {"error": f"bad json: {e}"})
            return self._send(200, {"ok": True, "smtp": set_smtp(body)})
        if p == "/api/smtp/test":
            res = notify_alerts(
                f"LanApp v{VERSION} Test Notification",
                f"This is a test alert from LanApp v{VERSION} at {now_iso()}.",
                force=True,
            )
            return self._send(200, res)
        if p == "/api/hygiene":
            length = int(self.headers.get("Content-Length","0"))
            try: body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception: body = {}
            code, payload = hygiene_control(body.get("action") or "status")
            return self._send(code, payload)
        if p == "/api/mcp_info":
            length = int(self.headers.get("Content-Length","0"))
            try: body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e: return self._send(400, {"error": f"bad json: {e}"})
            cur = get_mcp_config(include_key=True)
            new_key = None
            if body.get("rotate_key"):
                new_key = "lan_" + secrets.token_hex(20)
                cur["api_key"] = new_key
            if "require_auth" in body:
                cur["require_auth"] = bool(body["require_auth"])
                if cur["require_auth"] and not cur["api_key"]:
                    new_key = "lan_" + secrets.token_hex(20)
                    cur["api_key"] = new_key
            settings_set("mcp_config", {"require_auth": cur["require_auth"], "api_key": cur["api_key"]})
            out = {"ok": True, "mcp": get_mcp_config(include_key=False)}
            if new_key:
                out["generated_key"] = new_key
            return self._send(200, out)
        if p == "/mcp":
            length = int(self.headers.get("Content-Length","0"))
            try: req_obj = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e:
                return self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(e)}})
            code, payload = handle_mcp_jsonrpc(req_obj, self.headers)
            return self._send(code, payload)
        if p == "/api/host/ping":
            length = int(self.headers.get("Content-Length","0"))
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e:
                return self._send(400, {"error": f"bad json: {e}"})
            return self._send(200, ping_host((body.get("ip") or "").strip()))
        if p == "/api/host/wol":
            length = int(self.headers.get("Content-Length","0"))
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e:
                return self._send(400, {"error": f"bad json: {e}"})
            return self._send(200, send_wol((body.get("mac") or "").strip()))
        if p == "/api/providers/models":
            length = int(self.headers.get("Content-Length","0"))
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
                res = query_provider_models(
                    body.get("provider") or body.get("kind") or "openai",
                    url=body.get("url") or "",
                    api_key=body.get("api_key") or "",
                    timeout=12.0,
                )
                return self._send(200, res)
            except Exception as e:
                return self._send(200, {"ok": False, "error": str(e), "models": []})
        if p == "/api/settings/test":
            length = int(self.headers.get("Content-Length","0"))
            try:
                ep = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e:
                return self._send(400, {"error": f"bad json: {e}"})
            url = (ep.get("url") or "").rstrip("/")
            kind = (ep.get("kind") or "ollama").lower()
            key = (ep.get("api_key") or "").strip() or None
            try:
                res = query_provider_models(kind, url=url, api_key=key, timeout=10.0)
                mids = [m["id"] for m in res.get("models", [])]
                if mids:
                    return self._send(200, {"ok": True, "kind": kind, "models": mids, "details": res["models"]})
                if kind == "openclaw" and url:
                    host = urlparse(url).hostname
                    port = urlparse(url).port or 18789
                    info = probe_openclaw(host, port, timeout=4.0)
                    if info is not None:
                        return self._send(200, {"ok": True, "kind": "openclaw", "info": info})
                return self._send(200, {"ok": False, "error": f"No models returned by {kind} at {url or PROVIDER_DEFAULTS.get(kind,'')}"})
            except Exception as e:
                return self._send(200, {"ok": False, "error": str(e)})
        if p == "/api/ask":
            length = int(self.headers.get("Content-Length","0"))
            try:
                body = json.loads(self.rfile.read(length).decode() or "{}")
            except Exception as e:
                return self._send(400, {"error": f"bad json: {e}"})
            msgs = body.get("messages")
            q    = (body.get("question") or "").strip()
            if isinstance(msgs, list) and msgs:
                text, src = ai_chat_agent(msgs, max_tokens=int(body.get("max_tokens", 512)))
            elif q:
                text, src = ai_chat_agent(q, max_tokens=int(body.get("max_tokens", 512)))
            else:
                return self._send(400, {"error":"provide 'question' or 'messages'"})
            return self._send(200, {"answer": text or "", "source": src})
        return self._send(404, {"error": "not found"})

# ============================================================================
#   EMBEDDED UI -- LanApplication.html
# ============================================================================
# ============================================================================
#   EMBEDDED UI -- served from web/index.html
#   The UI used to live here as a 1,940-line Python string literal; editing CSS
#   meant editing Python and restarting the service. It is now a real file on
#   disk, loaded once at startup (falling back to a stub if missing) so the
#   frontend can be edited and version-controlled on its own.
# ============================================================================
UI_PATH = os.path.join(HERE, "web", "index.html")

def _load_ui():
    """Read web/index.html and substitute the version token.

    Returns the page text. Raises nothing: a missing or unreadable file yields a
    minimal diagnostic page so the service always starts and the fault is visible
    in the browser instead of taking the whole app down."""
    try:
        with open(UI_PATH, "r", encoding="utf-8") as fh:
            return fh.read().replace("__VERSION__", VERSION)
    except Exception as e:
        log(f"UI load failed from {UI_PATH}: {e}")
        return ("<!DOCTYPE html><html><body><h1>LanApp</h1>"
                f"<p>UI file missing or unreadable: {UI_PATH}</p>"
                f"<p>{e}</p></body></html>")

INDEX_HTML = _load_ui()


def backfill_vendors():
    """Fill vendor for hosts stored before the OUI table was refreshed, so the
    inventory corrects itself instead of waiting for the next full scan."""
    n = 0
    with db() as c:
        rows = c.execute("SELECT mac, vendor FROM hosts").fetchall()
        for mac, cur in rows:
            mac = (mac or "").upper()
            if cur or not mac or mac.startswith("NOMAC-"):
                continue
            v = vendor_of(mac)
            if v:
                c.execute("UPDATE hosts SET vendor=? WHERE mac=?", (v, mac))
                n += 1
    if n:
        log(f"vendor backfill: filled {n} hosts from OUI table")
    return n


# ---------------------------------------------------------------- main -----
def main():
    log(f"LanApp v{VERSION} starting")
    os.makedirs(DATA_DIR, exist_ok=True)
    check_tools()
    migrate_schema()
    load_oui()
    backfill_vendors()
    # initialise DB
    with db() as c: pass
    if os.geteuid() != 0:
        log("WARNING: not running as root -- ARP scan will fall back to ping sweep; "
            "rerun with sudo for accurate MAC/vendor data")
    if not NMAP:
        log("WARNING: nmap missing; basic discovery only, no port scans")
    threading.Thread(target=_scheduler_loop, daemon=True).start()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    if HOST in ("0.0.0.0", "::"):
        log(f"Listening on http://0.0.0.0:{PORT}/  (all interfaces -- accessible from LAN/Tailscale)")
        log("   override with LANAPP_HOST=127.0.0.1 if you want loopback only")
    else:
        log(f"Listening on http://{HOST}:{PORT}/")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        log("shutting down")
    finally:
        srv.server_close()

if __name__ == "__main__":
    main()
