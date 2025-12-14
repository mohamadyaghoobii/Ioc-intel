#!/usr/bin/env python3
import csv
import json
import argparse
import os
import re
from datetime import datetime

NOW = datetime.utcnow().isoformat() + "Z"

def norm_domain(v):
    v = v.strip().lower()
    v = v.replace("[.]", ".")
    v = re.sub(r"^https?://", "", v)
    v = v.split("/")[0]
    v = v.split(":")[0]
    return v

def norm_ip(v):
    return v.strip()

def norm_url(v):
    v = v.strip()
    return v

def guess_type(value):
    v = value.strip()
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", v):
        return "ip"
    if re.match(r"^(https?://)", v, re.I):
        return "url"
    if "/" in v and "." in v:
        return "url"
    if "." in v:
        return "domain"
    return "unknown"

def load_csv(path, forced_type=None, field_candidates=None):
    out = []
    if not os.path.exists(path):
        return out
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            val = None
            if field_candidates:
                for k in field_candidates:
                    if r.get(k):
                        val = r.get(k)
                        break
            if not val:
                val = r.get("ioc") or r.get("domain") or r.get("ip") or r.get("url")
            if not val:
                continue

            ioc_type = forced_type or r.get("ioc_type") or guess_type(val)
            if ioc_type == "domain":
                norm = norm_domain(val)
            elif ioc_type == "ip":
                norm = norm_ip(val)
            elif ioc_type == "url":
                norm = norm_url(val)
            else:
                continue

            score = r.get("threat_score") or r.get("score") or r.get("malicious_score") or "50"
            try:
                score = int(float(score))
            except:
                score = 50

            conf = (r.get("confidence") or "medium").strip().lower()
            cat = (r.get("category") or r.get("threat_type") or "unknown").strip().lower()
            sev = r.get("severity") or r.get("severity_level") or ""
            sev = sev.strip().lower()

            tags_raw = r.get("tags") or ""
            tags = []
            if tags_raw:
                if ";" in tags_raw:
                    tags = [t.strip() for t in tags_raw.split(";") if t.strip()]
                elif "," in tags_raw:
                    tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
                else:
                    tags = [tags_raw.strip()]

            first_seen = r.get("first_seen") or r.get("created") or r.get("date") or NOW
            last_seen = r.get("last_seen") or r.get("last_updated") or NOW
            source = r.get("source") or r.get("feed_name") or os.path.basename(path)

            out.append({
                "ioc": val,
                "normalized_ioc": norm,
                "ioc_type": ioc_type,
                "threat_score": score,
                "severity": sev or "",
                "confidence": conf,
                "category": cat,
                "tags": tags,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "is_active": True,
                "sources": [source],
                "updated_at": NOW
            })
    return out

def merge_dedupe(items):
    merged = {}
    for it in items:
        key = f'{it["ioc_type"]}:{it["normalized_ioc"]}'
        if key not in merged:
            merged[key] = it
            continue

        cur = merged[key]
        cur["threat_score"] = max(cur.get("threat_score", 0), it.get("threat_score", 0))

        if it.get("category") and it["category"] != "unknown":
            if cur.get("category") in ("", "unknown"):
                cur["category"] = it["category"]

        cur_tags = set(cur.get("tags", []))
        it_tags = set(it.get("tags", []))
        cur["tags"] = sorted(list(cur_tags | it_tags))

        cur_sources = set(cur.get("sources", []))
        it_sources = set(it.get("sources", []))
        cur["sources"] = sorted(list(cur_sources | it_sources))

        cur["first_seen"] = min(cur.get("first_seen", NOW), it.get("first_seen", NOW))
        cur["last_seen"] = max(cur.get("last_seen", NOW), it.get("last_seen", NOW))
        cur["updated_at"] = NOW

    return list(merged.values())

def write_json(path, items):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({
            "meta": {"generated_at": NOW, "count": len(items)},
            "items": items
        }, f, ensure_ascii=False)
    os.replace(tmp, path)

def write_csv(path, items):
    tmp = path + ".tmp"
    fields = ["ioc","normalized_ioc","ioc_type","threat_score","severity","confidence","category","tags","first_seen","last_seen","is_active","sources","updated_at"]
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for it in items:
            row = dict(it)
            row["tags"] = ";".join(it.get("tags", []))
            row["sources"] = ";".join(it.get("sources", []))
            w.writerow(row)
    os.replace(tmp, path)

def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    in_dir = "/opt/threatintel/unified-ioc/app/feeds"
    os.makedirs(in_dir, exist_ok=True)

    items = []
    items += load_csv(os.path.join(in_dir, "threat_domains.csv"), forced_type="domain", field_candidates=["ioc","domain"])
    items += load_csv(os.path.join(in_dir, "threat_ips.csv"), forced_type="ip", field_candidates=["ioc","ip"])
    items += load_csv(os.path.join(in_dir, "threat_urls.csv"), forced_type="url", field_candidates=["ioc","url"])

    unified = merge_dedupe(items)
    unified.sort(key=lambda x: (x.get("threat_score", 0), x.get("ioc_type",""), x.get("normalized_ioc","")), reverse=True)

    write_json(os.path.join(out_dir, "unified_ioc.json"), unified)
    write_csv(os.path.join(out_dir, "unified_ioc.csv"), unified)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    main(args.out)
