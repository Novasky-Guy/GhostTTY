"""GhostTTY log dashboard -- red/black themed, with geo heat map and stats.

Read-only viewer over the honeypot's events.jsonl + per-session transcripts.
Everything (charts, world map, geolocation) is rendered/computed server-side
with no external requests -- attacker IPs never leave the box.
"""
from __future__ import annotations

import collections
import html
import json
import math
import os
import threading
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, Response, abort, render_template_string, request

import geo

LOG_DIR = os.environ.get("GHOSTTTY_LOG_DIR", "/data/logs")
EVENTS_PATH = os.path.join(LOG_DIR, "events.jsonl")
SESSIONS_DIR = os.path.join(LOG_DIR, "sessions")
DASH_USER = os.environ.get("DASHBOARD_USER", "")
DASH_PASS = os.environ.get("DASHBOARD_PASS", "")
REFRESH_SECONDS = int(os.environ.get("DASHBOARD_REFRESH", "10"))

app = Flask(__name__)


# ---------------------------------------------------------------------------
# auth
# ---------------------------------------------------------------------------
def require_auth(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if DASH_USER:
            auth = request.authorization
            if not (auth and auth.username == DASH_USER and auth.password == DASH_PASS):
                return Response("Authentication required", 401,
                                {"WWW-Authenticate": 'Basic realm="GhostTTY"'})
        return fn(*a, **kw)
    return wrapper


# ---------------------------------------------------------------------------
# incremental, bounded log aggregation
#
# events.jsonl is append-only and can grow without limit, so we NEVER load the
# whole file. A running aggregate is kept in memory and only the bytes appended
# since the last read are parsed (tracked by byte offset). Truncation, rotation
# or deletion is detected and re-read from a bounded tail. Every in-memory
# structure is capped, so memory stays flat no matter how large the log gets.
# ---------------------------------------------------------------------------
MAX_SESSIONS = 5000       # sessions kept with full detail (oldest evicted)
MAX_IPS = 30000           # per-IP drill-down entries kept
MAX_TRACKED = 6000        # cap for the command / credential counters
INITIAL_TAIL = 48 * 1024 * 1024   # cold start: parse at most the last ~48 MB

_state = {"offset": 0, "inode": None, "agg": None}
_load_lock = threading.Lock()


def parse_ts(ts):
    try:
        return datetime.fromisoformat(ts)
    except (ValueError, TypeError):
        return None


def _epoch_hour(ts):
    d = parse_ts(ts)
    return int(d.timestamp() // 3600) if d else None


def _new_agg():
    C = collections.Counter
    return {
        "connections": 0, "auth_total": 0, "commands_total": 0,
        "downloads_total": 0, "keys_total": 0, "shell_sessions": 0,
        "usernames": C(), "passwords": C(), "creds": C(), "ip_counter": C(),
        "command_counter": C(), "clients": C(), "country_conns": C(),
        "sessions": collections.OrderedDict(), "ip_index": collections.OrderedDict(),
        "auth_hours": C(), "cmd_hours": C(), "conn_hours": C(),
        "downloads": collections.deque(maxlen=200),
        "implanted_keys": collections.deque(maxlen=200),
        "recent_auth": collections.deque(maxlen=300),
    }


def _sess(agg, sid):
    s = agg["sessions"].get(sid)
    if s is None:
        s = {"session_id": sid, "src_ip": None, "username": None,
             "client_version": None, "connect_ts": None, "end_ts": None,
             "term": None, "commands": [], "auth": [], "downloads": [],
             "sudo": [], "code_exec": [], "exec_attempts": [], "tunnels": [],
             "sshkeys": [], "events": 0, "cc": None, "is_shell": False}
        agg["sessions"][sid] = s
        if len(agg["sessions"]) > MAX_SESSIONS:
            agg["sessions"].popitem(last=False)
    return s


def _ipinfo(agg, ip):
    info = agg["ip_index"].get(ip)
    if info is None:
        info = {"ip": ip, "connects": 0, "auth": 0, "commands": 0, "downloads": 0,
                "first": None, "last": None, "cc": None,
                "usernames": set(), "sessions": set()}
        agg["ip_index"][ip] = info
        if len(agg["ip_index"]) > MAX_IPS:
            agg["ip_index"].popitem(last=False)
    return info


def _prune(agg):
    for k in ("command_counter", "creds"):
        if len(agg[k]) > 2 * MAX_TRACKED:
            agg[k] = collections.Counter(dict(agg[k].most_common(MAX_TRACKED)))


def _apply(agg, e):
    t = e.get("type")
    ip = e.get("src_ip")
    sid = e.get("session_id")
    ts = e.get("ts")
    cc = geo.country_of(ip) if ip else None
    if sid:
        s = _sess(agg, sid)
        s["events"] += 1
        if ip and not s["src_ip"]:
            s["src_ip"], s["cc"] = ip, cc
    if ip:
        info = _ipinfo(agg, ip)
        if cc:
            info["cc"] = cc
        d = parse_ts(ts)
        if d:
            if info["first"] is None or d < info["first"]:
                info["first"] = d
            if info["last"] is None or d > info["last"]:
                info["last"] = d
        if sid:
            info["sessions"].add(sid)

    if t == "connect":
        agg["connections"] += 1
        h = _epoch_hour(ts)
        if h is not None:
            agg["conn_hours"][h] += 1
        if sid:
            s = _sess(agg, sid)
            s["connect_ts"] = ts
            s["client_version"] = e.get("client_version")
        if ip:
            agg["ip_counter"][ip] += 1
            _ipinfo(agg, ip)["connects"] += 1
            if e.get("client_version"):
                agg["clients"][e["client_version"]] += 1
            if cc:
                agg["country_conns"][cc] += 1
    elif t == "auth_attempt":
        agg["auth_total"] += 1
        h = _epoch_hour(ts)
        if h is not None:
            agg["auth_hours"][h] += 1
        u, p = e.get("username", ""), e.get("password", "")
        agg["usernames"][u] += 1
        agg["passwords"][p] += 1
        agg["creds"][f"{u} / {p}"] += 1
        agg["recent_auth"].append(e)
        if sid:
            s = _sess(agg, sid)
            s["auth"].append(e)
            if e.get("success"):
                s["username"] = u
        if ip:
            info = _ipinfo(agg, ip)
            info["auth"] += 1
            info["usernames"].add(u)
    elif t == "session_shell":
        if sid:
            s = _sess(agg, sid)
            s["term"] = e.get("term")
            if e.get("username"):
                s["username"] = e["username"]
            if not s["is_shell"]:
                s["is_shell"] = True
                agg["shell_sessions"] += 1
    elif t == "command":
        agg["commands_total"] += 1
        h = _epoch_hour(ts)
        if h is not None:
            agg["cmd_hours"][h] += 1
        agg["command_counter"][e.get("command", "").strip()] += 1
        if sid:
            s = _sess(agg, sid)
            s["commands"].append(e)
            if not s["is_shell"]:
                s["is_shell"] = True
                agg["shell_sessions"] += 1
        if ip:
            _ipinfo(agg, ip)["commands"] += 1
    elif t == "download_attempt":
        agg["downloads_total"] += 1
        agg["downloads"].append(e)
        if sid:
            _sess(agg, sid)["downloads"].append(e)
        if ip:
            _ipinfo(agg, ip)["downloads"] += 1
    elif t in ("sudo_attempt", "su_attempt", "passwd_change"):
        if sid:
            _sess(agg, sid)["sudo"].append(e)
    elif t in ("code_exec", "script_run", "git_clone"):
        if sid:
            _sess(agg, sid)["code_exec"].append(e)
    elif t == "tunnel_attempt":
        if sid:
            _sess(agg, sid)["tunnels"].append(e)
    elif t == "ssh_key_implant":
        agg["keys_total"] += 1
        agg["implanted_keys"].append(e)
        if sid:
            _sess(agg, sid)["sshkeys"].append(e)
    elif t == "exec_attempt":
        if sid:
            _sess(agg, sid)["exec_attempts"].append(e)
    elif t in ("session_end", "disconnect"):
        if sid:
            _sess(agg, sid)["end_ts"] = ts


def load():
    """Return the running aggregate, parsing only newly-appended log bytes."""
    with _load_lock:
        return _load_locked()


def _load_locked():
    if _state["agg"] is None:
        _state["agg"] = _new_agg()
    try:
        st = os.stat(EVENTS_PATH)
    except OSError:
        return _state["agg"]
    # Truncation / rotation / deletion -> reset and re-read a bounded tail.
    if st.st_size < _state["offset"] or _state["inode"] not in (None, st.st_ino):
        _state["offset"] = 0
        _state["agg"] = _new_agg()
    _state["inode"] = st.st_ino
    if st.st_size <= _state["offset"]:
        return _state["agg"]
    agg = _state["agg"]
    try:
        with open(EVENTS_PATH, "rb") as fh:
            start = _state["offset"]
            if start == 0 and st.st_size > INITIAL_TAIL:
                fh.seek(st.st_size - INITIAL_TAIL)
                fh.readline()          # discard the partial first line
                start = fh.tell()
            fh.seek(start)
            data = fh.read()
    except OSError:
        return agg
    consumed = 0
    for line in data.splitlines(keepends=True):
        if not line.endswith(b"\n"):
            break                       # partial trailing line -> next poll
        consumed += len(line)
        s = line.strip()
        if not s:
            continue
        try:
            _apply(agg, json.loads(s))
        except (ValueError, TypeError):
            continue
    _state["offset"] = start + consumed
    _prune(agg)
    return agg


def view(agg):
    """Template-facing snapshot; top-N lists computed on demand from counters."""
    return {
        "connections": agg["connections"], "auth_total": agg["auth_total"],
        "commands_total": agg["commands_total"], "downloads_total": agg["downloads_total"],
        "keys_total": agg["keys_total"], "shell_sessions": agg["shell_sessions"],
        "unique_ips": len(agg["ip_counter"]), "countries": len(agg["country_conns"]),
        "country_conns": dict(agg["country_conns"]),
        "top_usernames": agg["usernames"].most_common(12),
        "top_passwords": agg["passwords"].most_common(12),
        "top_creds": agg["creds"].most_common(12),
        "top_ips": agg["ip_counter"].most_common(12),
        "top_commands": agg["command_counter"].most_common(15),
        "top_clients": agg["clients"].most_common(8),
        "top_countries": agg["country_conns"].most_common(12),
        "downloads": list(agg["downloads"])[::-1],
        "implanted_keys": list(agg["implanted_keys"])[::-1],
        "sessions": agg["sessions"], "ip_index": agg["ip_index"],
        "auth_hours": agg["auth_hours"], "cmd_hours": agg["cmd_hours"],
        "conn_hours": agg["conn_hours"], "recent_auth": agg["recent_auth"],
    }


def tail_events(n=200):
    """Read only the last few hundred KB of the log for the raw-events view."""
    try:
        with open(EVENTS_PATH, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 768 * 1024))
            data = fh.read()
    except OSError:
        return []
    out = []
    for line in data.split(b"\n"):
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except (ValueError, TypeError):
            continue
    return out[-n:]


# ---------------------------------------------------------------------------
# time bucketing + SVG charts
# ---------------------------------------------------------------------------
def bucketize(hours, rng):
    """Build (labels, counts) for a range from an hour-bucket Counter."""
    now = datetime.now(timezone.utc)

    def hsum(start_dt, span):
        h0 = int(start_dt.timestamp() // 3600)
        return sum(hours.get(h0 + i, 0) for i in range(span))

    if rng == "day":
        base = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
        h0 = int(base.timestamp() // 3600)
        labels = [datetime.fromtimestamp((h0 + i) * 3600, timezone.utc).strftime("%Hh")
                  for i in range(24)]
        counts = [hours.get(h0 + i, 0) for i in range(24)]
    elif rng == "week":
        base = now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=6)
        labels = [(base + timedelta(days=i)).strftime("%a %d") for i in range(7)]
        counts = [hsum(base + timedelta(days=i), 24) for i in range(7)]
    elif rng == "year":
        labels, counts = [], []
        for i in range(12):
            em = (now.year * 12 + (now.month - 1)) - (11 - i)
            yy, mm = em // 12, em % 12 + 1
            start = datetime(yy, mm, 1, tzinfo=timezone.utc)
            nxt = datetime(yy + (mm == 12), (mm % 12) + 1, 1, tzinfo=timezone.utc)
            labels.append(start.strftime("%b"))
            counts.append(hsum(start, int((nxt - start).total_seconds() // 3600)))
    else:  # month
        base = now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=29)
        labels = [(base + timedelta(days=i)).strftime("%m/%d") for i in range(30)]
        counts = [hsum(base + timedelta(days=i), 24) for i in range(30)]
    return labels, counts


def svg_bar(labels, values, title="", height=210, color="var(--acc)"):
    w, h = 900, height
    ml, mr, mt, mb = 44, 12, 24, 34
    iw, ih = w - ml - mr, h - mt - mb
    n = len(values) or 1
    maxv = max(values) if values and max(values) > 0 else 1
    step = iw / n
    bw = max(2, step * 0.68)
    parts = [f'<svg viewBox="0 0 {w} {h}" class="chart" preserveAspectRatio="none">']
    # gridlines + y labels
    for frac in (0, 0.5, 1.0):
        y = mt + ih * (1 - frac)
        val = int(round(maxv * frac))
        parts.append(f'<line x1="{ml}" y1="{y:.1f}" x2="{w-mr}" y2="{y:.1f}" class="grid"/>')
        parts.append(f'<text x="{ml-6}" y="{y+3:.1f}" class="ylab">{val}</text>')
    for i, v in enumerate(values):
        bh = ih * (v / maxv)
        x = ml + i * step + (step - bw) / 2
        y = mt + ih - bh
        parts.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{bh:.1f}" rx="2" '
            f'class="bar"><title>{html.escape(labels[i])}: {v}</title></rect>')
    every = max(1, n // 12)
    for i, lab in enumerate(labels):
        if i % every == 0:
            x = ml + i * step + step / 2
            parts.append(f'<text x="{x:.1f}" y="{h-12}" class="xlab">{html.escape(lab)}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _ramp(t):
    """Interpolate dim-red -> bright-red for t in [0,1]."""
    a, b = (58, 20, 22), (255, 43, 43)
    return "#%02x%02x%02x" % tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def svg_worldmap(country_counts):
    w, h = geo.MAP_W, geo.MAP_H
    paths = geo.country_paths()
    # aggregate A2 connection counts into A3 (the map's keying)
    a3c = {}
    for cc, cnt in country_counts.items():
        a3 = geo.a3_of_a2(cc)
        if a3:
            a3c[a3] = a3c.get(a3, 0) + cnt
    maxc = max(a3c.values()) if a3c else 1
    parts = [f'<svg viewBox="0 0 {w} {h}" class="worldmap" preserveAspectRatio="xMidYMid meet">']
    parts.append('<defs><linearGradient id="leg" x1="0" x2="1" y1="0" y2="0">'
                 '<stop offset="0" stop-color="#3a1416"/><stop offset="1" stop-color="#ff2b2b"/>'
                 '</linearGradient></defs>')
    parts.append(f'<rect x="0" y="0" width="{w}" height="{h}" class="ocean"/>')
    hot = []
    for a3, d in paths.items():
        cnt = a3c.get(a3, 0)
        if cnt > 0:
            hot.append((a3, d, cnt))
        else:
            parts.append(f'<path d="{d}" class="cc"/>')
    for a3, d, cnt in sorted(hot, key=lambda x: x[2]):
        t = math.log1p(cnt) / math.log1p(maxc)
        nm = html.escape(geo.a3_name(a3))
        # inline `style` (not the fill attribute) so it beats the .cc CSS rule
        parts.append(f'<path d="{d}" class="cc hot" style="fill:{_ramp(t)}">'
                     f'<title>{nm}: {cnt} connection{"s" if cnt != 1 else ""}</title></path>')
    # legend
    lx, ly, lw = 18, h - 26, 150
    parts.append(f'<rect x="{lx}" y="{ly}" width="{lw}" height="8" rx="2" fill="url(#leg)"/>')
    parts.append(f'<text x="{lx}" y="{ly-4}" class="leglab">1</text>')
    parts.append(f'<text x="{lx+lw}" y="{ly-4}" class="leglab" text-anchor="end">{maxc} connections</text>')
    parts.append("</svg>")
    return "".join(parts)


def flag(cc):
    if not cc or len(cc) != 2 or not cc.isalpha():
        return ""
    try:
        return "".join(chr(0x1F1E6 + ord(c.upper()) - ord("A")) for c in cc)
    except ValueError:
        return ""


def fmt_ts(ts):
    d = parse_ts(ts) if isinstance(ts, str) else ts
    if not d:
        return "-"
    try:
        return d.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError, AttributeError):
        return str(ts)


def duration(a, b):
    da, db = parse_ts(a), parse_ts(b)
    if not da or not db:
        return "—"
    s = int((db - da).total_seconds())
    if s < 0:
        return "—"
    return f"{s}s" if s < 60 else f"{s//60}m{s%60}s"


app.jinja_env.filters["ts"] = fmt_ts
app.jinja_env.filters["flag"] = flag


# ---------------------------------------------------------------------------
# templates
# ---------------------------------------------------------------------------
BASE = """
<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
{% if refresh %}<meta http-equiv=refresh content="{{ refresh }}">{% endif %}
<title>GhostTTY — {{ title }}</title>
<style>
:root{--bg:#08080a;--panel:#131316;--panel2:#0e0e11;--edge:#26262b;--fg:#ece6e6;
--dim:#8b8288;--acc:#ff2b2b;--acc2:#ff6161;--warn:#ffb454;--bad:#ff4d4d;--ok:#46d17f;
--mono:ui-monospace,'Cascadia Code',Consolas,monospace}
*{box-sizing:border-box}html,body{margin:0}body{background:var(--bg);color:var(--fg);
font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
a{color:var(--acc2);text-decoration:none}a:hover{color:var(--acc)}
header{background:linear-gradient(90deg,#160a0a,#08080a 60%);border-bottom:1px solid var(--edge);
padding:13px 22px;display:flex;align-items:center;gap:20px;position:sticky;top:0;z-index:9}
header h1{font-size:19px;margin:0;letter-spacing:.5px;font-weight:800}
header h1 .g{color:var(--acc);text-shadow:0 0 14px rgba(255,43,43,.55)}
nav{display:flex;gap:16px;flex-wrap:wrap}nav a{color:var(--dim);font-weight:600;font-size:13px}
nav a.on,nav a:hover{color:var(--fg)}
.live{margin-left:auto;color:var(--dim);font-size:12px;display:flex;align-items:center;gap:7px}
.dot{width:8px;height:8px;border-radius:50%;background:var(--acc);box-shadow:0 0 9px var(--acc);animation:p 1.8s infinite}
@keyframes p{50%{opacity:.3}}
main{padding:22px;max-width:1240px;margin:0 auto}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:13px;margin-bottom:20px}
.card{background:var(--panel);border:1px solid var(--edge);border-radius:11px;padding:15px;position:relative;overflow:hidden}
.card:before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--acc);opacity:.0}
.card.acc:before{opacity:.9}.card .n{font-size:27px;font-weight:800;letter-spacing:.5px}
.card .l{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.7px;margin-top:2px}
.card.acc .n{color:var(--acc)}.card.warn .n{color:var(--warn)}.card.bad .n{color:var(--bad)}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:860px){.cols{grid-template-columns:1fr}}
.panel{background:var(--panel);border:1px solid var(--edge);border-radius:11px;overflow:hidden;margin-bottom:16px}
.panel h2{margin:0;padding:11px 15px;font-size:12px;text-transform:uppercase;letter-spacing:.7px;
color:var(--dim);border-bottom:1px solid var(--edge);background:var(--panel2);display:flex;align-items:center;gap:8px}
.panel h2 .sp{margin-left:auto;font-weight:400;text-transform:none;letter-spacing:0}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:8px 15px;border-bottom:1px solid var(--edge);vertical-align:top}
th{color:var(--dim);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.5px}
tr:last-child td{border-bottom:none}tbody tr:hover td{background:#191418}
code,.mono{font-family:var(--mono)}.mono.ip{color:var(--acc2)}
.pill{display:inline-block;padding:1px 8px;border-radius:20px;font-size:11px;font-weight:600;
background:#241c1c;color:var(--dim);border:1px solid var(--edge)}
.pill.ok{color:var(--ok);border-color:#1d4331}.pill.no{color:var(--bad);border-color:#4a2222}
.pill.dl{color:var(--warn);border-color:#4a3a1d}
.term{background:#050506;color:#e6cccc;font-family:var(--mono);font-size:12.5px;white-space:pre-wrap;
word-break:break-word;padding:15px;border-radius:8px;border:1px solid var(--edge);max-height:620px;overflow:auto}
.muted{color:var(--dim)}.small{font-size:12px}.empty{padding:30px;text-align:center;color:var(--dim)}
.chart{width:100%;height:auto;display:block}
.chart .grid{stroke:#26222500;stroke:rgba(255,255,255,.06)}
.chart .ylab{fill:var(--dim);font-size:10px;text-anchor:end;font-family:var(--mono)}
.chart .xlab{fill:var(--dim);font-size:10px;text-anchor:middle;font-family:var(--mono)}
.chart .bar{fill:var(--acc);opacity:.85}.chart .bar:hover{fill:var(--acc2);opacity:1}
.worldmap{width:100%;height:auto;display:block;background:#070709;border-radius:8px}
.worldmap .ocean{fill:#070709}
.worldmap .cc{fill:#17171c;stroke:#26262c;stroke-width:.4}
.worldmap .cc.hot{stroke:#ff7a7a;stroke-width:.5}
.worldmap .cc.hot:hover{stroke:#fff;stroke-width:1}
.worldmap .leglab{fill:var(--dim);font-size:11px;font-family:var(--mono)}
.ranges{display:flex;gap:6px}.ranges a{padding:3px 11px;border:1px solid var(--edge);border-radius:16px;
font-size:12px;color:var(--dim)}.ranges a.on{background:var(--acc);color:#fff;border-color:var(--acc)}
.bars{display:flex;flex-direction:column;gap:7px;padding:12px 15px}
.brow{display:flex;align-items:center;gap:9px;font-size:13px}
.brow .lab{width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.brow .track{flex:1;height:8px;background:#221a1a;border-radius:5px;overflow:hidden}
.brow .track>i{display:block;height:100%;background:linear-gradient(90deg,#7a1414,var(--acc))}
.brow .v{width:44px;text-align:right;color:var(--dim);font-family:var(--mono)}
.att{color:var(--dim);font-size:11px;padding:8px 15px;border-top:1px solid var(--edge)}
</style></head><body>
<header>
<h1><span class=g>Ghost</span>TTY</h1>
<nav>
<a class="{{ 'on' if title=='Overview' }}" href="/">Overview</a>
<a class="{{ 'on' if title=='Statistics' }}" href="/stats">Statistics</a>
<a class="{{ 'on' if title=='Sessions' }}" href="/sessions">Sessions</a>
<a class="{{ 'on' if title=='Credentials' }}" href="/credentials">Credentials</a>
<a class="{{ 'on' if title=='Downloads' }}" href="/downloads">Downloads</a>
<a class="{{ 'on' if title=='Events' }}" href="/events">Events</a>
</nav>
<span class=live><span class=dot></span>live · {{ refresh }}s</span>
</header>
<main>{{ body|safe }}</main>
</body></html>
"""


def page(title, body, refresh=REFRESH_SECONDS):
    return render_template_string(BASE, title=title, body=body, refresh=refresh)


def bars_html(rows, maxv=None):
    if not rows:
        return '<div class=empty>No data yet.</div>'
    maxv = maxv or (max(v for _, v in rows) or 1)
    out = ['<div class=bars>']
    for lab, v in rows:
        pct = 100 * v / maxv
        out.append(f'<div class=brow><div class=lab>{lab}</div>'
                   f'<div class=track><i style="width:{pct:.0f}%"></i></div>'
                   f'<div class=v>{v}</div></div>')
    out.append("</div>")
    return "".join(out)


OVERVIEW = """
<div class=grid>
 <div class="card acc"><div class=n>{{ s.connections }}</div><div class=l>Connections</div></div>
 <div class="card"><div class=n>{{ s.unique_ips }}</div><div class=l>Unique IPs</div></div>
 <div class="card"><div class=n>{{ s.countries }}</div><div class=l>Countries</div></div>
 <div class="card warn"><div class=n>{{ s.auth_total }}</div><div class=l>Auth attempts</div></div>
 <div class="card"><div class=n>{{ s.commands_total }}</div><div class=l>Commands</div></div>
 <div class="card bad"><div class=n>{{ s.downloads_total }}</div><div class=l>Downloads</div></div>
 <div class="card bad"><div class=n>{{ s.keys_total }}</div><div class=l>Keys implanted</div></div>
</div>
<div class=panel><h2>Attack origins <span class=sp>{{ geo_note }}</span></h2>
 {{ worldmap|safe }}
</div>
<div class=panel><h2>Login attempts · last 24h</h2>{{ chart|safe }}</div>
<div class=cols>
 <div class=panel><h2>Recent sessions</h2>
  {% if recent %}<table><tr><th>When</th><th>Source</th><th>User</th><th>Cmds</th><th></th></tr>
  {% for x in recent %}<tr>
   <td class=small>{{ x.connect_ts|ts }}</td>
   <td class=small>{{ x.cc|flag }} <a class="mono ip" href="/ip/{{ x.src_ip }}">{{ x.src_ip or '?' }}</a></td>
   <td class=mono>{{ x.username or '—' }}</td><td>{{ x.commands|length }}</td>
   <td><a href="/session/{{ x.session_id }}">view →</a></td>
  </tr>{% endfor %}</table>
  {% else %}<div class=empty>Waiting for connections…</div>{% endif %}
 </div>
 <div class=panel><h2>Top source countries</h2>{{ countries_bars|safe }}</div>
</div>
<div class=cols>
 <div class=panel><h2>Top credentials</h2>
  {% if s.top_creds %}<table>{% for c,n in s.top_creds %}<tr><td class=mono>{{ c }}</td><td class=muted style="text-align:right">{{ n }}</td></tr>{% endfor %}</table>
  {% else %}<div class=empty>—</div>{% endif %}</div>
 <div class=panel><h2>Top source IPs</h2>
  {% if s.top_ips %}<table>{% for ip,n in s.top_ips %}<tr>
   <td>{{ (ip_cc.get(ip))|flag }} <a class="mono ip" href="/ip/{{ ip }}">{{ ip }}</a></td>
   <td class=muted style="text-align:right">{{ n }}</td></tr>{% endfor %}</table>
  {% else %}<div class=empty>—</div>{% endif %}</div>
</div>
<div class=panel><h2>Most-run commands</h2>
 {% if s.top_commands %}<table>{% for c,n in s.top_commands %}<tr><td class=mono>{{ c[:90] }}</td><td class=muted style="text-align:right">{{ n }}</td></tr>{% endfor %}</table>
 {% else %}<div class=empty>—</div>{% endif %}</div>
"""


STATS = """
<div class=panel><h2>Activity over time <span class=sp><span class=ranges>
 {% for r in ['day','week','month','year'] %}<a class="{{ 'on' if r==rng }}" href="/stats?range={{ r }}">{{ r }}</a>{% endfor %}
</span></span></h2>
<div style="padding:14px 15px 4px"><div class=muted small style="margin-bottom:4px">Login attempts</div>{{ auth_chart|safe }}</div>
<div style="padding:8px 15px 16px"><div class=muted small style="margin-bottom:4px">Commands run</div>{{ cmd_chart|safe }}</div>
</div>
<div class=panel><h2>Connections</h2>
<div style="padding:14px 15px 16px">{{ conn_chart|safe }}</div></div>
<div class=cols>
 <div class=panel><h2>Top countries</h2>{{ countries_bars|safe }}</div>
 <div class=panel><h2>SSH clients</h2>
  {% if s.top_clients %}<table>{% for c,n in s.top_clients %}<tr><td class="mono small">{{ c }}</td><td class=muted style="text-align:right">{{ n }}</td></tr>{% endfor %}</table>
  {% else %}<div class=empty>—</div>{% endif %}</div>
</div>
"""


SESSIONS = """
<div class=panel><h2>Sessions <span class=sp>{{ rows|length }}</span></h2>
{% if rows %}<table>
<tr><th>Connected</th><th>Source</th><th>User</th><th>Client</th><th>Cmds</th><th>DL</th><th>Dur</th><th></th></tr>
{% for x in rows %}<tr>
 <td class=small>{{ x.connect_ts|ts }}</td>
 <td class=small>{{ x.cc|flag }} <a class="mono ip" href="/ip/{{ x.src_ip }}">{{ x.src_ip or '?' }}</a></td>
 <td class=mono>{{ x.username or '—' }}</td>
 <td class="mono small muted">{{ (x.client_version or '')[:24] }}</td>
 <td>{{ x.commands|length }}</td>
 <td>{% if x.downloads %}<span class="pill dl">{{ x.downloads|length }}</span>{% else %}0{% endif %}</td>
 <td class="small muted">{{ x.dur }}</td>
 <td><a href="/session/{{ x.session_id }}">view →</a></td>
</tr>{% endfor %}</table>{% else %}<div class=empty>No sessions yet.</div>{% endif %}</div>
"""


IPPAGE = """
<p><a href="/">← overview</a></p>
<div class=panel><h2>{{ ip|flag if False }}Source {{ cc|flag }} <span class="mono ip">{{ ip }}</span>
 <span class=sp>{{ cname }}</span></h2>
<div class=grid style="margin:14px 15px">
 <div class=card><div class=n style="font-size:17px">{{ info.connects }}</div><div class=l>Connections</div></div>
 <div class=card><div class=n style="font-size:17px">{{ info.auth }}</div><div class=l>Auth attempts</div></div>
 <div class=card><div class=n style="font-size:17px">{{ info.commands }}</div><div class=l>Commands</div></div>
 <div class=card><div class=n style="font-size:17px">{{ info.downloads }}</div><div class=l>Downloads</div></div>
 <div class=card><div class=n style="font-size:13px">{{ info.first|ts }}</div><div class=l>First seen</div></div>
 <div class=card><div class=n style="font-size:13px">{{ info.last|ts }}</div><div class=l>Last seen</div></div>
</div></div>
{% if usernames %}<div class=panel><h2>Usernames tried</h2><div style="padding:12px 15px">
 {% for u in usernames %}<span class=pill style="margin:2px">{{ u }}</span> {% endfor %}</div></div>{% endif %}
<div class=panel><h2>Sessions from this IP <span class=sp>{{ rows|length }}</span></h2>
{% if rows %}<table><tr><th>Connected</th><th>User</th><th>Cmds</th><th>DL</th><th></th></tr>
{% for x in rows %}<tr><td class=small>{{ x.connect_ts|ts }}</td><td class=mono>{{ x.username or '—' }}</td>
<td>{{ x.commands|length }}</td><td>{{ x.downloads|length }}</td>
<td><a href="/session/{{ x.session_id }}">view →</a></td></tr>{% endfor %}</table>
{% else %}<div class=empty>—</div>{% endif %}</div>
"""


SESSION = """
<p><a href="/sessions">← sessions</a></p>
<div class=grid>
 <div class=card><div class=n style="font-size:15px">{{ s.cc|flag }} <a class="mono ip" href="/ip/{{ s.src_ip }}">{{ s.src_ip or '?' }}</a></div><div class=l>Source</div></div>
 <div class=card><div class=n style="font-size:16px">{{ s.username or '—' }}</div><div class=l>User</div></div>
 <div class=card><div class=n style="font-size:16px">{{ s.commands|length }}</div><div class=l>Commands</div></div>
 <div class=card><div class=n style="font-size:14px">{{ s.connect_ts|ts }}</div><div class=l>Connected</div></div>
</div>
{% if s.auth %}<div class=panel><h2>Authentication</h2><table>
<tr><th>#</th><th>username</th><th>password</th><th>result</th></tr>
{% for a in s.auth %}<tr><td>{{ a.attempt }}</td><td class=mono>{{ a.username }}</td><td class=mono>{{ a.password }}</td>
<td>{% if a.success %}<span class="pill ok">accepted</span>{% else %}<span class="pill no">rejected</span>{% endif %}</td></tr>{% endfor %}</table></div>{% endif %}
{% if s.tunnels %}<div class=panel><h2>Tunnel / pivot attempts</h2><table>
{% for x in s.tunnels %}<tr><td class=mono>{{ x.direction }}</td><td class=mono>{{ x.dest_host or x.listen_host or '' }}:{{ x.dest_port or x.listen_port or '' }}</td></tr>{% endfor %}</table></div>{% endif %}
{% if s.downloads %}<div class=panel><h2>Download attempts</h2><table>
{% for d in s.downloads %}<tr><td class=mono>{{ d.tool }}</td><td class=mono style="color:var(--warn);word-break:break-all">{{ d.url }}</td></tr>{% endfor %}</table></div>{% endif %}
{% if s.sshkeys %}<div class=panel><h2>SSH keys implanted (persistence)</h2><table>
{% for k in s.sshkeys %}<tr><td class=mono style="word-break:break-all;color:var(--warn)">{{ k.key }}</td></tr>{% endfor %}</table></div>{% endif %}
{% if s.code_exec %}<div class=panel><h2>Interpreter / payloads</h2><table>
{% for c in s.code_exec %}<tr><td class=mono>{{ c.interpreter or c.type }}</td><td class=mono>{{ (c.code or c.script or c.url or '')[:200] }}</td></tr>{% endfor %}</table></div>{% endif %}
<div class=panel><h2>Command timeline</h2>
{% if s.commands %}<table><tr><th>time</th><th>cwd</th><th>command</th></tr>
{% for c in s.commands %}<tr><td class="small muted">{{ c.ts|ts }}</td><td class="mono small muted">{{ c.cwd }}</td><td class=mono>{{ c.command }}</td></tr>{% endfor %}</table>
{% else %}<div class=empty>No commands.</div>{% endif %}</div>
<div class=panel><h2>Transcript replay</h2>
{% if transcript %}<div class=term>{{ transcript|safe }}</div>{% else %}<div class=empty>No transcript.</div>{% endif %}</div>
"""


CREDS = """
<div class=cols>
 <div class=panel><h2>Usernames</h2>{{ user_bars|safe }}</div>
 <div class=panel><h2>Passwords</h2>{{ pass_bars|safe }}</div>
</div>
<div class=panel><h2>Attempts <span class=sp>latest 200</span></h2>
{% if attempts %}<table><tr><th>time</th><th>source</th><th>username</th><th>password</th><th>result</th></tr>
{% for a in attempts %}<tr><td class="small muted">{{ a.ts|ts }}</td>
<td>{{ (ip_cc.get(a.src_ip))|flag }} <a class="mono ip" href="/ip/{{ a.src_ip }}">{{ a.src_ip }}</a></td>
<td class=mono>{{ a.username }}</td><td class=mono>{{ a.password }}</td>
<td>{% if a.success %}<span class="pill ok">ok</span>{% else %}<span class="pill no">no</span>{% endif %}</td></tr>{% endfor %}</table>
{% else %}<div class=empty>—</div>{% endif %}</div>
"""


DOWNLOADS = """
<div class=panel><h2>Download &amp; fetch attempts</h2>
{% if s.downloads %}<table><tr><th>time</th><th>source</th><th>tool</th><th>URL</th><th>saved as</th></tr>
{% for d in s.downloads %}<tr><td class="small muted">{{ d.ts|ts }}</td>
<td>{{ (ip_cc.get(d.src_ip))|flag }} <a class="mono ip" href="/ip/{{ d.src_ip }}">{{ d.src_ip }}</a></td>
<td class=mono>{{ d.tool }}</td><td class=mono style="color:var(--warn);word-break:break-all">{{ d.url }}</td>
<td class=mono>{{ d.save_as or '' }}</td></tr>{% endfor %}</table>
{% else %}<div class=empty>No download attempts yet.</div>{% endif %}</div>
<div class=panel><h2>SSH keys implanted <span class=sp>attacker persistence keys</span></h2>
{% if s.implanted_keys %}<table><tr><th>time</th><th>source</th><th>user</th><th>public key</th></tr>
{% for k in s.implanted_keys %}<tr><td class="small muted">{{ k.ts|ts }}</td>
<td>{{ (ip_cc.get(k.src_ip))|flag }} <a class="mono ip" href="/ip/{{ k.src_ip }}">{{ k.src_ip }}</a></td>
<td class=mono>{{ k.username }}</td>
<td class=mono style="color:var(--warn);word-break:break-all">{{ k.key }}</td></tr>{% endfor %}</table>
{% else %}<div class=empty>None captured yet. (Bots writing to ~/.ssh/authorized_keys show up here.)</div>{% endif %}</div>
"""


EVENTS = """
<div class=panel><h2>Raw events <span class=sp>latest {{ evs|length }} · <a href="/api/events.jsonl">jsonl</a></span></h2>
{% if evs %}<table><tr><th>time</th><th>type</th><th>src</th><th>session</th><th>detail</th></tr>
{% for e in evs %}<tr><td class="small muted">{{ e.ts|ts }}</td><td><span class=pill>{{ e.type }}</span></td>
<td class="mono small">{% if e.src_ip %}<a href="/ip/{{ e.src_ip }}">{{ e.src_ip }}</a>{% endif %}</td>
<td class="mono small"><a href="/session/{{ e.session_id }}">{{ (e.session_id or '')[:8] }}</a></td>
<td class="mono small">{{ e.detail }}</td></tr>{% endfor %}</table>{% else %}<div class=empty>—</div>{% endif %}</div>
"""


def _detail(e):
    t = e.get("type")
    keys = {"auth_attempt": ["username", "password", "success"], "command": ["command"],
            "download_attempt": ["tool", "url"], "connect": ["client_version"],
            "tunnel_attempt": ["direction", "dest_host", "dest_port"],
            "ssh_key_implant": ["username", "key"],
            "sudo_attempt": ["password", "command"], "unknown_command": ["command"],
            "code_exec": ["interpreter", "code"], "disconnect": ["reason"]}.get(t)
    if keys:
        return " ".join(f"{k}={e.get(k)}" for k in keys if e.get(k) is not None)[:160]
    return " ".join(f"{k}={v}" for k, v in e.items() if k not in ("ts", "type", "session_id", "src_ip"))[:160]


# ---------------------------------------------------------------------------
# routes
# ---------------------------------------------------------------------------
@app.route("/")
@require_auth
def overview():
    s = view(load())
    recent = list(s["sessions"].values())[::-1][:12]
    labels, vals = bucketize(s["auth_hours"], "day")
    countries_bars = bars_html([(f"{flag(cc)} {geo.country_name(cc)}", n) for cc, n in s["top_countries"]])
    ip_cc = {ip: info["cc"] for ip, info in s["ip_index"].items()}
    geo_note = f"{s['countries']} countries · geolocation by DB-IP" if geo.available() else "geo DB unavailable"
    body = render_template_string(
        OVERVIEW, s=s, recent=recent, ip_cc=ip_cc,
        worldmap=svg_worldmap(s["country_conns"]), geo_note=geo_note,
        chart=svg_bar(labels, vals), countries_bars=countries_bars)
    return page("Overview", body)


@app.route("/stats")
@require_auth
def stats():
    s = view(load())
    rng = request.args.get("range", "week")
    if rng not in ("day", "week", "month", "year"):
        rng = "week"
    al, av = bucketize(s["auth_hours"], rng)
    cl, cv = bucketize(s["cmd_hours"], rng)
    nl, nv = bucketize(s["conn_hours"], rng)
    countries_bars = bars_html([(f"{flag(cc)} {geo.country_name(cc)}", n) for cc, n in s["top_countries"]])
    body = render_template_string(
        STATS, s=s, rng=rng, countries_bars=countries_bars,
        auth_chart=svg_bar(al, av), cmd_chart=svg_bar(cl, cv), conn_chart=svg_bar(nl, nv))
    return page("Statistics", body)


@app.route("/sessions")
@require_auth
def sessions_view():
    s = view(load())
    rows = []
    for x in list(s["sessions"].values())[::-1]:
        x = dict(x)
        x["dur"] = duration(x["connect_ts"], x["end_ts"])
        rows.append(x)
    return page("Sessions", render_template_string(SESSIONS, rows=rows))


@app.route("/ip/<ip>")
@require_auth
def ip_page(ip):
    s = view(load())
    info = s["ip_index"].get(ip)
    if not info:
        abort(404)
    rows = [x for x in s["sessions"].values() if x["src_ip"] == ip][::-1]
    cc = info["cc"]
    return page(f"IP {ip}", render_template_string(
        IPPAGE, ip=ip, cc=cc, cname=geo.country_name(cc) if cc else "Unknown",
        info=info, usernames=sorted(info["usernames"]), rows=rows))


@app.route("/session/<sid>")
@require_auth
def session_detail(sid):
    s = view(load())
    sess = s["sessions"].get(sid)
    if not sess:
        abort(404)
    transcript = ""
    path = os.path.join(SESSIONS_DIR, f"{sid}.log")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            transcript = html.escape(fh.read())
    except FileNotFoundError:
        transcript = ""
    return page(f"Session {sid[:8]}", render_template_string(SESSION, s=sess, transcript=transcript))


@app.route("/credentials")
@require_auth
def credentials():
    s = view(load())
    attempts = list(s["recent_auth"])[::-1]
    ip_cc = {ip: info["cc"] for ip, info in s["ip_index"].items()}
    return page("Credentials", render_template_string(
        CREDS, attempts=attempts, ip_cc=ip_cc,
        user_bars=bars_html(s["top_usernames"]), pass_bars=bars_html(s["top_passwords"])))


@app.route("/downloads")
@require_auth
def downloads():
    s = view(load())
    ip_cc = {ip: info["cc"] for ip, info in s["ip_index"].items()}
    return page("Downloads", render_template_string(DOWNLOADS, s=s, ip_cc=ip_cc))


@app.route("/events")
@require_auth
def events_view():
    evs = tail_events(200)[::-1]
    for e in evs:
        e["detail"] = _detail(e)
    return page("Events", render_template_string(EVENTS, evs=evs))


@app.route("/api/stats")
@require_auth
def api_stats():
    s = view(load())
    out = {k: v for k, v in s.items()
           if k not in ("sessions", "ip_index", "auth_hours", "cmd_hours",
                        "conn_hours", "recent_auth")}
    return Response(json.dumps(out, default=str), mimetype="application/json")


@app.route("/api/events.jsonl")
@require_auth
def api_events():
    def stream():
        try:
            with open(EVENTS_PATH, encoding="utf-8") as fh:
                yield from fh
        except FileNotFoundError:
            yield ""
    return Response(stream(), mimetype="application/x-ndjson")


@app.route("/healthz")
def healthz():
    return "ok"


def main():
    host = os.environ.get("DASHBOARD_HOST", "0.0.0.0")
    port = int(os.environ.get("DASHBOARD_PORT", "8080"))
    print(f"[dashboard] serving on {host}:{port}, reading {LOG_DIR}", flush=True)
    try:
        from waitress import serve
        serve(app, host=host, port=port, threads=8, ident="GhostTTY")
    except ImportError:
        app.run(host=host, port=port)


if __name__ == "__main__":
    main()
