import os
import json
import urllib.request
import urllib.parse
from datetime import datetime, timezone

def _now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def fetch(limit=2000):
    token = os.getenv("THREATFOX_AUTH_TOKEN") or os.getenv("ABUSECH_AUTH_TOKEN")
    if not token:
        return []

    url = "https://threatfox-api.abuse.ch/api/v1/"
    payload = {"query": "get_iocs", "days": 7}

    data = urllib.parse.urlencode(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("User-Agent", "unified-ioc/1.0")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("Auth-Key", token)

    with urllib.request.urlopen(req, timeout=30) as r:
        body = r.read().decode("utf-8", errors="ignore")
    j = json.loads(body)

    out = []
    items = j.get("data") or []
    for it in items[:limit]:
        ioc = (it.get("ioc") or "").strip()
        ioc_type = (it.get("ioc_type") or "").strip().lower()
        confidence = (it.get("confidence_level") or "").strip().lower() or "medium"
        tags = []
        for k in ("malware", "malware_alias", "tags"):
            v = it.get(k)
            if isinstance(v, str) and v:
                tags += [t.strip() for t in v.split(",") if t.strip()]
        out.append({
            "ioc": ioc,
            "type_hint": ioc_type,
            "category": "malware",
            "confidence": confidence,
            "source": "threatfox",
            "source_weight": 40,
            "tags": sorted(set([t for t in tags if t])),
            "first_seen": it.get("first_seen") or None,
            "last_seen": it.get("last_seen") or _now()
        })
    return out
