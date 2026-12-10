# CyberWall

**Zero-API-Key Global Cyber Threat Wall Display & Plain-English Situation Report (SITREP) Engine.**

![Python](https://shields.io)
![API Keys](https://shields.io)
![Telemetry](https://shields.io)

`CyberWall` turns six unauthenticated government and security-research intelligence feeds—plus local host integrity telemetry—into a live situational awareness wall display and plain-English executive briefing, with **zero paid subscriptions, zero account sign-ups, and zero cloud dependencies**.

---

## Plain-English Overview: What It Is & Who Uses It

### Who Wants This
* **Security Operations Centers (SOCs), IT Directors & MSPs:** Teams that want a persistent, high-contrast wall monitor showing real global exploitation spikes, active botnet command servers, and cloud outages at a glance.
* **Executives, Operations Managers & Non-Technical Stakeholders:** Decision-makers who need to know *why* a threat score is elevated and *what action to take* in plain English rather than raw CVE IDs or packet logs.
* **Budget-Conscious & Sovereign Teams:** Organizations that want real-time open-source threat intelligence (OSINT) without paying thousands per year for commercial threat-feed API keys.

### How It Works
1. **Collects 6 Live Public Threat Feeds Automatically:** Polls CISA, abuse.ch, SANS Internet Storm Center, Cloudflare Status, and GitHub Security Advisories every 20–60 minutes with zero API keys.
2. **Translates Raw Metrics into Plain-English Briefings:** Compares current activity against historical baselines and generates an executive SITREP explaining what is elevated, naming the newest exploited flaw or cloud outage, checking local host health, and recommending concrete defensive action.
3. **Visualizes Global Threat Origins:** Renders live posture gauges, sparklines, and active botnet C2 host countries on a dark command-center display.

---

## Verified Live Data Receipts (December 10, 2026)

Captured directly from `cyberwall.db` and `/api/state` (`2026-12-10T18:41:19Z`) with **6 / 6 zero-key sensors live**:

| Feed / Sensor | Upstream Source | Auth Required | Verified Live Receipt |
| :--- | :--- | :---: | :--- |
| **Exploited Vulnerabilities (`kev`)** | CISA KEV Catalog (`cisa.gov`) | None | **1,824** real events (`1.5x` normal; latest: `CVE-2026-0342: Palo Alto Networks PAN-OS`) |
| **Botnet Command Servers (`feodo`)** | abuse.ch Feodo Tracker | None | Live C2 host geolocation (`US: 1 active`) |
| **Malware & RCE Advisories (`urlhaus`)** | GitHub Security Advisories API | None | **50** real advisories (`latest: 2026-12-10`) |
| **Global Attack Traffic (`ddos`)** | SANS ISC Ports `80 / 443 / 22` | None | Live honeypot scan pressure (`3.5x` normal) |
| **Cloud & Net Outages (`outage`)** | Cloudflare & GitHub Status APIs | None | **40** real incidents (`2.6x` normal; `[Cloudflare] Temporary disruption in logpush delivery`) |
| **SANS InfoCon (`infocon`)** | SANS Internet Storm Center | None | Live threat level (`YELLOW`) |
| **Local Host Shield (`sys-sentinel`)** | Local BLAKE3 Integrity Ledger | None | Read-only SQLite correlation (`Scan #41: ALL CLEAR`) |

---

## Technical Architecture Review (Systems & Security Engineering)

* **Zero-Key Multi-Source Ingestion (`collectors.py`):** Polls six unauthenticated JSON/CSV feeds on staggered 20–60 minute schedules into WAL-mode SQLite (`store.py`).
* **Baseline-Relative Anomaly Scoring & Host Correlation (`scoring.py`):** Computes weighted baseline ratios without inflating single-feed spikes, and queries `sys-sentinel`'s BLAKE3 ledger via read-only SQLite URI (`mode=ro`) to fuse global threat posture (`Active — 66.5/100`) with local host health.
* **Data Honesty & Transparency:** All posture scores, sparklines, event feeds, C2 country counts, and SITREP headlines are 100% live upstream data. Map destination arcs toward major global hubs serve as visual topology indicators while arc origins reflect real active C2 host countries.

## Quick Start
```bash
pip install flask
cd cyberwall
python3 app.py
# Open http://localhost:5000 (or http://<host-ip>:5000 on your local network)
```
