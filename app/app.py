from fastapi import FastAPI, Query
from fastapi.responses import JSONResponse
import json, os

BASE = "/var/www/threatintel/unified-ioc/feeds"
app = FastAPI(title="Unified IOC API")

def load_feed():
    path = f"{BASE}/unified_ioc.json"
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/api/meta")
def meta():
    data = load_feed()
    if not data:
        return JSONResponse(status_code=404, content={"error": "feed not generated"})
    return data.get("meta", {})

@app.get("/api/iocs")
def iocs(
    ioc_type: str = Query(default="*", alias="type"),
    category: str = "*",
    confidence: str = "*",
    source: str = "*",
    active: str = "*",
    min_score: int = 0,
    q: str = "",
    limit: int = 500
):
    data = load_feed()
    if not data:
        return JSONResponse(status_code=404, content={"error": "feed not generated"})

    items = data.get("items", [])
    ql = (q or "").strip().lower()

    out = []
    for it in items:
        if ioc_type != "*" and it.get("ioc_type") != ioc_type:
            continue
        if category != "*" and it.get("category") != category:
            continue
        if confidence != "*" and it.get("confidence") != confidence:
            continue
        if source != "*" and source not in (it.get("sources") or []):
            continue
        if active != "*" and str(bool(it.get("is_active", True))).lower() != active.lower():
            continue
        if int(it.get("threat_score") or 0) < min_score:
            continue
        if ql:
            blob = " ".join([
                str(it.get("ioc","")),
                str(it.get("normalized_ioc","")),
                str(it.get("category","")),
                str(it.get("confidence","")),
                " ".join(it.get("tags") or []),
                " ".join(it.get("sources") or []),
            ]).lower()
            if ql not in blob:
                continue
        out.append(it)
        if len(out) >= limit:
            break

    return {"meta": data.get("meta", {}), "items": out}

@app.get("/api/stats")
def stats():
    data = load_feed()
    if not data:
        return JSONResponse(status_code=404, content={"error": "feed not generated"})
    items = data.get("items", [])

    by_type = {}
    by_cat = {}
    by_conf = {}
    by_source = {}
    by_severity = {"critical":0, "high":0, "medium":0, "low":0}

    def calc_sev(score: int):
        if score >= 90:
            return "critical"
        if score >= 70:
            return "high"
        if score >= 40:
            return "medium"
        return "low"

    for it in items:
        t = it.get("ioc_type","unknown")
        c = it.get("category","unknown")
        cf = it.get("confidence","unknown")
        sc = int(it.get("threat_score") or 0)

        by_type[t] = by_type.get(t,0) + 1
        by_cat[c] = by_cat.get(c,0) + 1
        by_conf[cf] = by_conf.get(cf,0) + 1

        for s in (it.get("sources") or ["unknown"]):
            by_source[s] = by_source.get(s,0) + 1

        by_severity[calc_sev(sc)] += 1

    return {
        "meta": data.get("meta", {}),
        "by_type": by_type,
        "by_category": by_cat,
        "by_confidence": by_conf,
        "by_source": by_source,
        "by_severity": by_severity
    }
