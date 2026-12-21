#!/usr/bin/env python3
"""Подготовить каталог KEV к загрузке в DataLens. Только стандартная библиотека Python."""
import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
REQUIRED = {"cveID", "vendorProject", "product", "dateAdded", "dueDate", "knownRansomwareCampaignUse"}
FIELDS = ["cve_id", "vendor", "product", "added_date", "added_year", "added_month", "due_date", "window_days", "ransomware_status"]

def prepare(src: Path, dest: Path, report: Path):
    raw = src.read_bytes()
    source_hash = hashlib.sha256(raw).hexdigest()
    rows = []
    seen = set()
    with src.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        missing = REQUIRED - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"Отсутствуют поля: {sorted(missing)}")
        for idx, record in enumerate(reader, 2):
            cve = record["cveID"].strip()
            vendor = record["vendorProject"].strip()
            product = record["product"].strip()
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve) or cve in seen:
                raise ValueError(f"Строка {idx}: неверный или повторный CVE: {cve}")
            if not vendor or not product:
                raise ValueError(f"Строка {idx}: отсутствует производитель или продукт")
            added = date.fromisoformat(record["dateAdded"])
            due = date.fromisoformat(record["dueDate"])
            days = (due - added).days
            if days < 0:
                raise ValueError(f"Строка {idx}: срок раньше даты включения")
            status = record["knownRansomwareCampaignUse"].strip()
            if status not in {"Known", "Unknown"}:
                raise ValueError(f"Строка {idx}: неизвестный статус: {status!r}")
            seen.add(cve)
            rows.append(dict(cve_id=cve, vendor=vendor, product=product,
                             added_date=added.isoformat(), added_year=added.year,
                             added_month=added.replace(day=1).isoformat(),
                             due_date=due.isoformat(), window_days=days,
                             ransomware_status=status))
    if not rows:
        raise ValueError("Исходный каталог пуст")
    rows.sort(key=lambda x: (x["added_date"], x["cve_id"]))
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    def summary(data):
        return {
            "count": len(data),
            "ransomware": dict(Counter(x["ransomware_status"] for x in data)),
            "thresholds": {str(k): sum(x["window_days"] <= k for x in data) for k in (7, 14, 21, 30)},
            "top_vendors": Counter(x["vendor"] for x in data).most_common(10),
            "added_by_month": dict(sorted(Counter(x["added_month"] for x in data).items())),
        }
    stats = summary(rows)
    stats.update({"source_file": src.name, "source_sha256": source_hash,
                  "source_git_blob_sha1": hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
                  "prepared_sha256": hashlib.sha256(dest.read_bytes()).hexdigest(),
                  "unique_cve": len(seen), "min_added_date": rows[0]["added_date"],
                  "max_added_date": rows[-1]["added_date"], "min_window_days":min(x["window_days"] for x in rows),
                  "max_window_days":max(x["window_days"] for x in rows),
                  "added_by_year":dict(sorted(Counter(x["added_year"] for x in rows).items())),
                  "year_2026":summary([x for x in rows if x["added_year"]==2026])})
    report.write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Готово: {len(rows)} уникальных CVE, SHA-256 исходника {source_hash}")

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, default=HERE/"Исходник"/"CISA_KEV_2026-12-18.csv")
    p.add_argument("--out", type=Path, default=HERE/"KEV_DataLens.csv")
    p.add_argument("--report", type=Path, default=HERE/"Контрольные_значения.json")
    args=p.parse_args()
    prepare(args.source, args.out, args.report)
