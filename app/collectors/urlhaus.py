import csv
import gzip
import io
import urllib.request
from datetime import datetime, timezone

def _now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def fetch(limit=5000):
    url = "https://urlhaus.abuse.ch/downloads/csv_recent/"
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", "unified-ioc/1.0")

    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read()

    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)

    text = raw.decode("utf-8", errors="ignore")
    f = io.StringIO(text)

    out = []
    reader = csv.reader(f)
    for row in reader:
        if not row:
            continue
        if row[0].startswith("#"):
            continue
        if len(row) < 3:
            continue
        ioc = (row[2] or "").strip()
        if not ioc:
            continue

        out.append({
            "ioc": ioc,
            "type_hint": "url",
            "category": "malware",
            "confidence": "high",
            "source": "urlhaus",
            "source_weight": 45,
            "tags": [],
            "first_seen": None,
            "last_seen": _now()
        })
        if len(out) >= limit:
            break

    return out
