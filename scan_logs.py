"""Scan vpn_error_log.txt inside db/logs.zip. Access logs are skipped."""

from __future__ import annotations

import collections
import csv
import io
import json
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOGS = ROOT / "db" / "logs.zip"
OUT = ROOT / "data"

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TIME_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+\s*")
NUM_RE = re.compile(r"\b\d+\b")


def signature(line: str) -> str:
    text = TIME_RE.sub("", line.strip())
    text = re.sub(r"failed to retrieve response for \S+", "failed to retrieve response for <HOST>", text)
    text = re.sub(r"https://[^\s\"]+", "https://<DOH>", text)
    text = IP_RE.sub("<IP>", text)
    text = NUM_RE.sub("<N>", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:220]


def category(text: str) -> str:
    value = text.lower()
    if "cannot find the pending request" in value or "dns:" in value:
        return "dns"
    if "timeout" in value or "timed out" in value or "deadline" in value or "i/o timeout" in value:
        return "timeout"
    if "handshake" in value or "certificate" in value or "tls:" in value:
        return "tls"
    if "refused" in value or "connection reset" in value or "broken pipe" in value:
        return "connection_reset"
    if "unreachable" in value or "no route" in value:
        return "unreachable"
    if "quota" in value or "traffic limit" in value or "limit exceeded" in value:
        return "quota"
    return "other"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    counts: collections.Counter[str] = collections.Counter()
    users: dict[str, set[str]] = collections.defaultdict(set)
    cats: collections.Counter[str] = collections.Counter()
    cat_users: dict[str, set[str]] = collections.defaultdict(set)
    seen: set[tuple[str, int]] = set()
    archives = 0
    with_log = 0
    skipped_dupes = 0
    lines = 0

    with zipfile.ZipFile(LOGS) as outer:
        members = [i for i in outer.infolist() if i.filename.endswith(".zip")]
        for info in members:
            archives += 1
            parts = info.filename.split("/")
            user_id = parts[1] if len(parts) > 2 else ""
            key = (user_id, info.file_size)
            if key in seen:
                skipped_dupes += 1
                continue
            seen.add(key)
            raw = outer.read(info)
            with zipfile.ZipFile(io.BytesIO(raw)) as inner:
                names = {Path(n.filename).name: n for n in inner.infolist()}
                member = names.get("vpn_error_log.txt")
                if member is None:
                    continue
                with_log += 1
                text = inner.read(member).decode("utf-8", "replace")
                for line in text.splitlines():
                    if "[Error]" not in line and "[Warning]" not in line:
                        continue
                    lines += 1
                    sign = signature(line)
                    if not sign:
                        continue
                    counts[sign] += 1
                    if len(users[sign]) < 5000:
                        users[sign].add(user_id)
                    cat = category(sign)
                    cats[cat] += 1
                    cat_users[cat].add(user_id)
            if archives % 100 == 0:
                print(f"archives {archives} error logs {with_log} lines {lines}", flush=True)

    top = counts.most_common(30)
    rows = [
        {"signature": sign, "occurrences": n, "user_archives": len(users[sign])}
        for sign, n in top
    ]
    path = OUT / "log_error_signatures.csv"
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=("signature", "occurrences", "user_archives"))
        writer.writeheader()
        writer.writerows(rows)
    summary = {
        "inner_archives": archives,
        "unique_user_and_size": len(seen),
        "duplicate_archives_skipped": skipped_dupes,
        "archives_with_vpn_error_log": with_log,
        "error_lines": lines,
        "distinct_signatures": len(counts),
        "categories": dict(cats),
        "users_by_category": {k: len(v) for k, v in cat_users.items()},
        "top": rows[:15],
    }
    (OUT / "log_scan.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)


if __name__ == "__main__":
    main()
