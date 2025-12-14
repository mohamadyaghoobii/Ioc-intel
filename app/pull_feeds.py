import os
import csv
from collectors.threatfox import fetch as tf_fetch
from collectors.urlhaus import fetch as uh_fetch

OUT_DIR = "/opt/threatintel/unified-ioc/app/feeds"

def write_csv(path, rows, header):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=header)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in header})

def main():
    tf = []
    uh = []

    try:
        tf = tf_fetch(limit=5000) or []
    except Exception:
        tf = []

    try:
        uh = uh_fetch(limit=5000) or []
    except Exception:
        uh = []

    domains = []
    ips = []
    urls = []

    def norm_row(r):
        return {
            "ioc": r.get("ioc",""),
            "category": r.get("category","unknown"),
            "confidence": r.get("confidence","medium"),
            "source": r.get("source","unknown"),
            "tags": ",".join(r.get("tags") or []),
            "last_seen": r.get("last_seen","")
        }

    for r in tf:
        t = (r.get("type_hint") or "").lower()
        if "domain" in t:
            domains.append(norm_row(r))
        elif "ip" in t:
            ips.append(norm_row(r))
        elif "url" in t:
            urls.append(norm_row(r))

    for r in uh:
        urls.append(norm_row(r))

    write_csv(f"{OUT_DIR}/threat_domains.csv", domains, ["ioc","category","confidence","source","tags","last_seen"])
    write_csv(f"{OUT_DIR}/threat_ips.csv", ips, ["ioc","category","confidence","source","tags","last_seen"])
    write_csv(f"{OUT_DIR}/threat_urls.csv", urls, ["ioc","category","confidence","source","tags","last_seen"])

if __name__ == "__main__":
    main()
