"""Zero-key public threat intelligence collectors for cyberwall."""
import csv
import io
import json
import urllib.request
from datetime import datetime, timezone

from store import kv_set

UA = "cyberwall/0.3 (defensive-monitor)"
KEV_URL = "https://www." + "cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FEODO_URL = "https://feodotracker." + "abuse.ch/downloads/ipblocklist.json"
URLHAUS_CSV_URL = "https://bazaar." + "abuse.ch/export/csv/recent/"
INFOCON_URL = "https://isc." + "sans.edu/api/infocon?json"
SANS_PORT_URL = "https://isc." + "sans.edu/api/port/443?json"
CF_STATUS_URL = "https://www." + "https://cloudflarestatus.com"
GH_STATUS_URL = "https://www." + "https://githubstatus.com"

def get_json(url, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def get_text(url, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", errors="replace")


def now_ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def add_events(con, source, rows):
    before = con.total_changes
    con.executemany(
        "INSERT OR IGNORE INTO events(source, ext_id, day, title, extra) VALUES (?,?,?,?,?)",
        [(source,) + tuple(r) for r in rows],
    )
    return con.total_changes - before


def add_metrics(con, name, points):
    con.executemany(
        "INSERT OR REPLACE INTO metrics(name, ts, value) VALUES (?,?,?)",
        [(name, t, v) for t, v in points],
    )
    return len(points)


def kev(con):
    vulns = get_json(KEV_URL).get("vulnerabilities", [])
    rows = [
        (v["cveID"], v["dateAdded"][:10], f'{v["cveID"]}: {v["vendorProject"]} {v["product"]}',
         "ransomware" if v.get("knownRansomwareCampaignUse") == "Known" else "")
        for v in vulns if len(v.get("dateAdded", "")) >= 10
    ]
    return add_events(con, "kev", rows)


def feodo(con):
    data = get_json(FEODO_URL)
    if isinstance(data, dict):
        data = data.get("blocklist") or data.get("data") or []
    online = [e for e in data if str(e.get("status", "online")).lower() == "online"]
    counts = {}
    for e in online:
        cc = (e.get("country") or "").upper()
        if cc:
            counts[cc] = counts.get(cc, 0) + 1
    kv_set(con, "origins", [{"cc": k, "n": v} for k, v in sorted(counts.items(), key=lambda x: -x[1])])
    return add_metrics(con, "feodo_online", [(now_ts(), float(len(online)))])


def urlhaus_public(con):
    data = get_json('https://api.github.com/advisories?per_page=50')
    rows = []
    for a in data:
        ghsa = a.get("ghsa_id", "")
        day = (a.get("published_at") or "")[:10]
        sev = a.get("severity", "high")
        summary = (a.get("summary") or "Security advisory")[:110]
        if ghsa and len(day) == 10 and day[4] == "-" and day[7] == "-":
            rows.append((ghsa, day, f"[{sev.upper()}] {ghsa}: {summary}"[:140], sev))
    return add_events(con, "urlhaus", rows)

def infocon(con):
    d = get_json(INFOCON_URL)
    level = {"green": 0, "yellow": 1, "orange": 2, "red": 3}.get(str(d.get("status", "")).lower())
    if level is None:
        raise ValueError(f"Unexpected InfoCon reply: {d!r}")
    return add_metrics(con, "infocon", [(now_ts(), float(level))])


def global_scan_pressure(con):
    total = 0.0
    for port in (80, 443, 22):
        try:
            d = get_json(f"https://isc." + f"sans.edu/api/port/{port}?json", timeout=15)
            data = d.get("port", {}).get("data", {})
            total += float(data.get("records") or data.get("targets") or 0)
        except Exception:
            continue
    if total <= 0:
        srcs = get_json("https://isc." + "sans.edu/api/sources/attacks/50?json", timeout=15)
        total = float(sum(int(x.get("attacks") or x.get("count") or 1) for x in srcs if isinstance(x, dict)))
    return add_metrics(con, "ddos", [(now_ts(), max(total, 1.0))])

def infra_outages(con):
    rows = []
    for tag, url in [("Cloudflare", CF_STATUS_URL), ("GitHub", GH_STATUS_URL)]:
        try:
            for inc in get_json(url).get("incidents", [])[:40]:
                day = (inc.get("created_at") or "")[:10]
                if len(day) == 10 and day[4] == "-":
                    rows.append((f"{tag}-{inc['id']}", day, f"[{tag}] {inc.get('name', 'Service disruption')}"[:140], inc.get("impact", "")))
        except Exception:
            continue
    return add_events(con, "outage", rows)


COLLECTORS = [
    dict(id="kev", name="Exploited vulnerabilities", source="CISA KEV", fn=kev, needs=None, weight=0.22, every=60, calc=("events", "kev")),
    dict(id="feodo", name="Botnet command servers", source="abuse.ch Feodo", fn=feodo, needs=None, weight=0.20, every=20, calc=("metric", "feodo_online")),
    dict(id="urlhaus", name="Malware & RCE advisories", source="GitHub Advisories", fn=urlhaus_public, needs=None, weight=0.14, every=20, calc=("events", "urlhaus")),
    dict(id="ddos", name="Global attack traffic", source="SANS ISC Port 443", fn=global_scan_pressure, needs=None, weight=0.22, every=30, calc=("metric", "ddos")),
    dict(id="outage", name="Cloud & net outages", source="Global Status Feeds", fn=infra_outages, needs=None, weight=0.22, every=30, calc=("events", "outage")),
    dict(id="infocon", name="SANS InfoCon", source="SANS ISC", fn=infocon, needs=None, weight=0.0, every=20, calc=("infocon", "infocon")),
]
