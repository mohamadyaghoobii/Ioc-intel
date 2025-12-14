
# ☠️ Unified IOC Platform — *Ioc‑intel*
> **SOC‑grade Threat Intelligence Engine**  
> Built for speed, scale, and full control 🕶️

---

## 🧠 What is this?
**Ioc‑intel** is a self‑hosted Threat Intelligence Platform designed to:
- Aggregate IOC data from **global trusted OSINT sources**
- Normalize & score them into a **Unified IOC model**
- Serve both **humans (UI)** and **machines (API / SIEM / Splunk)**
- Auto‑update, version, and push feeds continuously

Think of it as:

> 🧩 *MISP — but lighter, faster, opinionated, and SOC‑customizable*

---

## 🏗️ Architecture (Big Picture)

```
[ OSINT / Abuse.ch / CSV / Feeds ]
                ↓
        [ Feed Collectors ]
                ↓
     [ Normalization + Scoring ]
                ↓
       [ Unified IOC Engine ]
                ↓
        ┌───────────────┐
        │ FastAPI API   │
        │ Static Feeds  │
        │ React UI      │
        └───────────────┘
                ↓
      Browser • SIEM • Splunk
```

---

## 🔩 Core Components

### 🧪 Feed Collectors
Located in:
```
app/collectors/
```
Each collector:
- Pulls from **trusted OSINT**
- Handles auth / rate limits
- Outputs raw IOC objects

Current sources:
- 🧬 **ThreatFox** (authenticated)
- 🦠 **URLhaus** (public dump)

---

### 🧠 Unified IOC Engine
Located in:
```
app/build_feeds.py
```
Responsibilities:
- IOC type detection (IP / Domain / URL)
- Normalization (`evil[.]com → evil.com`)
- De‑duplication
- Score calculation
- Severity mapping
- Tag enrichment

Outputs:
```
unified_ioc.json
unified_ioc.csv
meta.json
```

---

### ⚙️ API Layer (FastAPI)
```
GET /health
GET /api/iocs
GET /api/stats
GET /api/meta
```

Runs only on **localhost** (secure by design).  
Exposed via **Nginx reverse proxy**.

---

### 🕸️ Frontend — Unified IOC Console
Built with:
- ⚛️ React
- 💨 Vite
- 🎨 TailwindCSS

Features:
- KPI cards
- IOC table with filters
- Severity & score visualization
- Auto refresh
- Copy‑ready IOCs

SOC‑dark friendly 😈

---

## 🔐 Secrets & Security
- All API keys stored in `.env`
- `.env` excluded from Git
- Loaded securely via **systemd EnvironmentFile**
- No secrets ever pushed 🚫

---

## 🔄 Automation
- Cron‑based feed updates
- Atomic feed deployment
- Separate repo for generated outputs
- Designed for CI/CD and air‑gapped SOCs

---

## 🧭 Roadmap
- More sources (OTX, AbuseIPDB, Spamhaus)
- IOC aging & TTL
- Campaign & malware family correlation
- Splunk App (KV Store + dashboards)
- Detection engineering integration

---

## 🕶️ Final Words
This is **not a script**.  
This is a **Threat Intelligence platform foundation**.

Built for analysts.  
Owned by the SOC.  
Controlled by you.

☠️ *Stay ahead. Stay dark.*
