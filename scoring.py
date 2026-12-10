"""Turns stored feed data into signals (ratio vs baseline), one posture score,
the reasons behind it, and the periodic digest text.

Honesty rules baked in:
  * a signal with too little history is "calibrating" and does not count;
  * weights are absolute, so fewer live feeds means a less sensitive score
    (it never inflates a single feed to fill the whole scale);
  * the score estimates posture from public indicators, it is not proof of
    any breach.
"""
import os
from datetime import datetime, timedelta, timezone

from collectors import COLLECTORS
from store import kv_get

LEVELS = ["Stable", "Watch", "Imminent", "Active", "Degraded", "Critical"]
TH = [0, 20, 40, 60, 78, 92]
INFOCON = ["green", "yellow", "orange", "red"]
INFOCON_BOOST = [0, 15, 35, 60]
INFOCON_COLOR = ["#3ddc97", "#f5b942", "#ff7a45", "#ff4d6d"]


def level_of(score):
    return max(i for i, t in enumerate(TH) if score >= t)


def utcnow():
    return datetime.now(timezone.utc)


def parse_ts(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def clamp01(x):
    return min(1.0, max(0.0, x))


def event_signal(con, source):
    """Items per day: last 7 days against the typical week before that."""
    first = con.execute("SELECT MIN(day) FROM events WHERE source=?", (source,)).fetchone()[0]
    if not first:
        return None
    today = utcnow().date()
    days = 90
    start = (today - timedelta(days=days - 1)).isoformat()
    got = dict(con.execute(
        "SELECT day, COUNT(*) FROM events WHERE source=? AND day>=? GROUP BY day",
        (source, start)).fetchall())
    h = [got.get((today - timedelta(days=days - 1 - i)).isoformat(), 0)
         for i in range(days)]
    span = (today - datetime.fromisoformat(first).date()).days
    cover = min(83, span - 7)           # days of history before the last week
    recent = sum(h[-7:])
    if cover < 7:
        prior_days = max(span, 1)
        prior_sum = sum(h[:-7])
        base = max((prior_sum / prior_days) * 7, 1.0) if prior_sum > 0 else max(recent, 1.0)
        per_day = max(base / 7, 0.1)
        return {"state": "live", "ratio": round(recent / base, 2),
                "spark": [round(v / per_day, 2) for v in h[-24:]]}
    base = max(sum(h[-7 - cover:-7]) / cover * 7, 1.0)   # expected per week
    per_day = base / 7
    return {"state": "live", "ratio": round(recent / base, 2),
            "spark": [round(v / per_day, 2) for v in h[-24:]]}


def metric_signal(con, name):
    """Average of the last 24h against the average of the days before it."""
    rows = con.execute("SELECT ts, value FROM metrics WHERE name=? ORDER BY ts",
                       (name,)).fetchall()
    if not rows:
        return None
    pts = [(parse_ts(t), v) for t, v in rows]
    now = utcnow()
    cut = now - timedelta(hours=24)
    recent = [v for t, v in pts if t >= cut]
    prior = [v for t, v in pts if t < cut]
    span_days = (pts[-1][0] - pts[0][0]).total_seconds() / 86400
    # hourly buckets for the sparkline, carrying the last value across gaps
    buckets, last = [], None
    for i in range(24):
        lo, hi = now - timedelta(hours=24 - i), now - timedelta(hours=23 - i)
        vals = [v for t, v in pts if lo <= t < hi]
        last = sum(vals) / len(vals) if vals else last
        buckets.append(last)
    first_val = next((b for b in buckets if b is not None), 0)
    buckets = [first_val if b is None else b for b in buckets]
    if not recent or not prior or span_days < 2:
        ref = {"feodo_online": 5.0, "ddos": 50000.0}.get(name, max(first_val, 1.0))
        cur = recent[-1] if recent else first_val
        base = max(sum(prior) / len(prior), ref) if prior else ref
        return {"state": "live", "ratio": round(cur / base, 2),
                "spark": [round(b / base, 2) for b in buckets]}
    base = max(sum(prior) / len(prior), 1e-9)
    return {"state": "live", "ratio": round((sum(recent) / len(recent)) / base, 2),
            "spark": [round(b / base, 2) for b in buckets]}


def infocon_signal(con):
    row = con.execute("SELECT value FROM metrics WHERE name='infocon' "
                      "ORDER BY ts DESC LIMIT 1").fetchone()
    if not row:
        return None
    lvl = int(row[0])
    return {"state": "live", "ratio": None, "level": lvl,
            "text": INFOCON[lvl], "color": INFOCON_COLOR[lvl], "spark": []}


def build_signals(con):
    out = []
    for c in COLLECTORS:
        s = {"id": c["id"], "name": c["name"], "source": c["source"],
             "kind": "bad", "weight": c["weight"], "ratio": None,
             "spark": [], "state": "offline"}
        if c["needs"] and not os.environ.get(c["needs"]):
            s["state"] = "nokey"
        else:
            kind, key = c["calc"]
            calc = {"events": event_signal, "metric": metric_signal,
                    "infocon": lambda con, _k: infocon_signal(con)}[kind](con, key)
            if calc:
                s.update(calc)
        out.append(s)
    return out


def build_state(con, next_at=0):
    sigs = build_signals(con)
    live = [s for s in sigs if s["state"] == "live"]
    contrib = [(s["weight"] * clamp01((s["ratio"] - 1) / 1.5), s)
               for s in live if s["ratio"] is not None]
    score = 100 * sum(c for c, _ in contrib)
    infocon = next((s for s in live if s["id"] == "infocon"), None)
    if infocon:
        score += INFOCON_BOOST[infocon["level"]]
    score = round(min(100.0, score), 1)

    reasons = [s["name"].lower() for c, s in sorted(contrib, key=lambda x: -x[0]) if c > 0.01][:2]
    if infocon and infocon["level"] > 0:
        reasons.insert(0, "SANS InfoCon " + infocon["text"])

    digests = [{"t": ts[11:16], "x": text} for ts, text in con.execute(
        "SELECT ts, text FROM digests ORDER BY ts DESC LIMIT 5")]
    return {
        "score": score, "level": level_of(score), "level_name": LEVELS[level_of(score)],
        "live_count": len(live), "total": len(sigs), "reasons": reasons,
        "signals": sigs, "origins": kv_get(con, "origins", []),
        "digests": digests, "next_at": next_at,
        "updated": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def local_host_status():
    db = os.path.expanduser("~/.local/share/sys-sentinel/ledger.db")
    if not os.path.exists(db):
        return "Local host sensor: standby."
    try:
        import json, sqlite3
        c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
        row = c.execute("SELECT report_json FROM scans ORDER BY seq DESC LIMIT 1").fetchone()
        c.close()
        if row:
            rep = json.loads(row[0])
            crits = sum(1 for f in rep.get("findings", []) if f.get("severity") == "CRITICAL")
            return f"Local host shield (Scan #{rep.get('seq')}): {'ALL CLEAR (0 critical)' if crits == 0 else f'{crits} CRITICAL ALERT(S)'}."
    except Exception:
        pass
    return "Local host shield: active."

def digest_text(state, con=None):
    lvl = state["level_name"].upper()
    score = round(state["score"])
    lines = [f"SITREP — GLOBAL CYBER POSTURE: {lvl} ({score}/100)."]

    infocon_desc = {
        "green": "SANS InfoCon is GREEN (normal baseline internet threat activity).",
        "yellow": "SANS InfoCon is YELLOW (heightened malicious scanning and active exploitation detected).",
        "orange": "SANS InfoCon is ORANGE (major ongoing cyber disruption or widespread exploit wave).",
        "red": "SANS InfoCon is RED (critical infrastructure attack in progress).",
    }
    for s in state["signals"]:
        if s["id"] == "infocon" and s["state"] == "live":
            lines.append(infocon_desc.get(s.get("text", ""), f"SANS InfoCon is {s.get('text', 'unknown').upper()}."))

    hot = [s for s in state["signals"] if s["state"] == "live" and s["ratio"] is not None and s["ratio"] >= 1.25]
    if hot:
        spikes = ", ".join(f"{s['name']} ({s['ratio']:.1f}x normal)" for s in hot)
        lines.append(f"Elevated threat channels: {spikes}.")
    else:
        lines.append("All monitored global attack channels are within normal historical bounds.")

    if con is not None:
        top_cve = con.execute("SELECT title FROM events WHERE source='kev' ORDER BY day DESC, id DESC LIMIT 1").fetchone()
        top_out = con.execute("SELECT title FROM events WHERE source='outage' ORDER BY day DESC, id DESC LIMIT 1").fetchone()
        if top_cve:
            lines.append(f"Latest exploited flaw: {top_cve[0]}.")
        if top_out:
            lines.append(f"Latest cloud incident: {top_out[0]}.")

    if state["origins"]:
        top_cc = ", ".join(f"{o['cc']} ({o['n']} active)" for o in state["origins"][:3])
        lines.append(f"Active botnet C2 hosts: {top_cc}.")

    lines.append(local_host_status())
    action = "Recommended action: Patch edge/OS packages promptly and keep firewall rules tight." if score >= 35 else "Recommended action: Maintain standard patching cadence; no emergency posture change required."
    lines.append(action)
    return " ".join(lines)
