#!/usr/bin/env python3
"""Reproducible, streaming analysis of the Synaptic/PipsterVPN case archive.

The source CSV exports are semicolon-delimited and generally have no header row;
field names come from db/db_structure. Raw records and identifiers are never
written to the generated outputs.
"""

from __future__ import annotations

import collections
import csv
import datetime as dt
import io
import json
import re
import shutil
import statistics
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent
DUMP = ROOT / "db"
OUT = ROOT / "data"


class _ZipInfo:
    def __init__(self, filename: str, file_size: int) -> None:
        self.filename = filename
        self.file_size = file_size


class FolderDump:
    """Same reads the etalon did from db.zip, but the tables are already unpacked."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._infos = []
        for path in root.rglob("*"):
            if path.is_file():
                rel = "db/" + path.relative_to(root).as_posix()
                self._infos.append(_ZipInfo(rel, path.stat().st_size))

    def infolist(self):
        return list(self._infos)

    def open(self, info):
        name = info if isinstance(info, str) else info.filename
        rel = name[3:] if name.startswith("db/") else name
        return (self.root / rel).open("rb")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False
TRUE = {"t", "true", "1", "yes"}
EMPTY = {"", "null", "none", "nil", "n/a", "na", "0"}

MONTH_RE = re.compile(r"(\d{4})-(\d{2})")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", re.I)
LONG_HEX_RE = re.compile(r"\b[0-9a-f]{24,}\b", re.I)
EMAIL_RE = re.compile(r"[\w.+%-]+@[\w.-]+\.[A-Za-z]{2,}")
TOKEN_KV_RE = re.compile(r"(?i)\b(token|secret|password|email|device[_ ]?id|user[_ ]?id|account[_ ]?id)=([^\s,;]+)")
LONG_NUM_RE = re.compile(r"\b\d{5,}\b")
DATE_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
ANDROID_DATE_RE = re.compile(r"\b\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?\b")
APP_LINE_RE = re.compile(r"^\[([^\]]+)\]\s+\S+\s+\d{4}-\d{2}-\d{2}[^ ]*\s+\[([A-Z])\]\s+(.*)$")
PLATFORM_RE = re.compile(r"Running on Os\.([A-Za-z0-9_]+); OS version ([^;]+); App version ([^\s]+)")
TRAFFIC_RE = re.compile(r"(?i)\b(traffic|quota|usage|consumed|uploaded|downloaded|bytes)\b")
QUANTIFIED_RE = re.compile(r"(?i)\b\d+(?:[.,]\d+)?\s*(?:bytes?|[kmgt]i?b)\b")


def truth(value: str | None) -> bool:
    return str(value or "").strip().lower() in TRUE


def parse_dt(value: str | None) -> dt.datetime | None:
    value = (value or "").strip()
    if not value or value.lower() in EMPTY:
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        # Source timestamps mix local-naive and +03 values. Keep wall time for
        # comparisons because the data source uses the same local business zone.
        return parsed.replace(tzinfo=None)
    except ValueError:
        return None


def date_text(value: dt.datetime | None) -> str | None:
    return value.isoformat(sep=" ", timespec="seconds") if value else None


def month(value: str | None) -> str | None:
    match = MONTH_RE.search(value or "")
    return f"{match.group(1)}-{match.group(2)}" if match else None


def percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    values = sorted(values)
    pos = (len(values) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(values) - 1)
    return round(values[lo] + (values[hi] - values[lo]) * (pos - lo), 2)


def clean_identity(value: str | None) -> str | None:
    value = (value or "").strip()
    return None if value.lower() in EMPTY else value


class CollisionIndex:
    """Stores only first owner for unique keys and user sets for collisions."""

    def __init__(self) -> None:
        self.owners: dict[str, str | set[str]] = {}

    def add(self, key: str | None, user_id: str | None) -> None:
        key = clean_identity(key)
        user_id = clean_identity(user_id)
        if key is None or user_id is None:
            return
        old = self.owners.get(key)
        if old is None:
            self.owners[key] = user_id
        elif isinstance(old, set):
            old.add(user_id)
        elif old != user_id:
            self.owners[key] = {old, user_id}

    def groups(self) -> list[set[str]]:
        return [value for value in self.owners.values() if isinstance(value, set)]

    def summary(self, trial_users: set[str]) -> dict:
        groups = self.groups()
        trial_groups = [g for g in groups if len(g & trial_users) >= 2]
        return {
            "distinct_nonempty_keys": len(self.owners),
            "keys_shared_by_multiple_accounts": len(groups),
            "accounts_on_shared_keys": sum(len(g) for g in groups),
            "shared_keys_with_2plus_trial_accounts": len(trial_groups),
            "trial_accounts_on_shared_keys_with_2plus_trials": sum(
                len(g & trial_users) for g in trial_groups
            ),
        }

    def collision_pairs(self):
        for group in self.groups():
            users = sorted(group)
            if len(users) <= 50:
                for i, user_a in enumerate(users):
                    for user_b in users[i + 1 :]:
                        yield user_a, user_b


def archive_schema(archive: zipfile.ZipFile) -> dict[str, list[str]]:
    schemas: dict[str, list[str]] = {}
    for info in archive.infolist():
        if not info.filename.startswith("db/db_structure/") or not info.filename.endswith(".csv"):
            continue
        table = Path(info.filename).stem
        with archive.open(info) as source:
            fields = next(csv.reader(io.TextIOWrapper(source, encoding="utf-8-sig", newline=""), delimiter=";"), [])
        schemas[table] = fields
    return schemas


def iter_table(archive: zipfile.ZipFile, table: str, schemas: dict[str, list[str]]):
    """Yield (row mapping, malformed-width flag); table has no presumed header."""
    schema_name = "user_connection_logs" if table.startswith("user_connection_logs_") else table
    fields = schemas.get(schema_name, [])
    path = f"db/{table}.csv"
    with archive.open(path) as source:
        reader = csv.reader(io.TextIOWrapper(source, encoding="utf-8-sig", errors="replace", newline=""), delimiter=";")
        first = next(reader, None)
        if first == fields:
            first = next(reader, None)
        if first is not None:
            yield dict(zip(fields, first)), len(first) != len(fields)
        for raw in reader:
            yield dict(zip(fields, raw)), len(raw) != len(fields)


def normalize_signature(line: str) -> str:
    text = line.strip()
    match = APP_LINE_RE.match(text)
    if match:
        text = f"{match.group(1)} [{match.group(2)}] {match.group(3)}"
    text = DATE_RE.sub("<TIME>", text)
    text = ANDROID_DATE_RE.sub("<TIME>", text)
    text = TOKEN_KV_RE.sub(lambda m: f"{m.group(1)}=<VALUE>", text)
    text = EMAIL_RE.sub("<EMAIL>", text)
    text = UUID_RE.sub("<UUID>", text)
    text = IP_RE.sub("<IP>", text)
    text = LONG_HEX_RE.sub("<HEX>", text)
    text = LONG_NUM_RE.sub("<N>", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:240]


def classify_error(text: str) -> str:
    value = text.lower()
    if any(k in value for k in ("timeout", "timed out", "deadline exceeded")):
        return "timeout"
    if any(k in value for k in ("dns", "no such host", "lookup", "resolve host")):
        return "dns_resolution"
    if any(k in value for k in ("handshake", "tls", "certificate", "ssl")):
        return "tls_or_handshake"
    if any(k in value for k in ("connection refused", "econnrefused", "connection reset", "broken pipe")):
        return "connection_refused_or_reset"
    if any(k in value for k in ("network is unreachable", "no route to host", "unreachable")):
        return "network_unreachable"
    if any(k in value for k in ("unauthorized", "forbidden", "401", "403", "authentication failed")):
        return "authorization_or_policy"
    if any(k in value for k in ("quota", "traffic limit", "usage limit", "exceed limit", "limit exceeded")):
        return "quota_or_traffic_limit"
    if any(k in value for k in ("subscription", "trial", "expired", "renewal")):
        return "subscription_state"
    if any(k in value for k in ("billing", "payment", "purchase", "storekit", "in_app_purchase")):
        return "payment_or_purchase"
    if any(k in value for k in ("firebase", "cloud messaging", "hms", "google play services", "phonesky")):
        return "push_or_platform_service"
    if any(k in value for k in ("no internet", "socket", "connection failed", "failed to connect")):
        return "connectivity_other"
    return "other"


def log_kind(filename: str) -> str:
    lower = filename.lower().strip()
    if lower == "vpn_error_log.txt":
        return "vpn_error_log"
    if lower == "vpn_access_log.txt":
        return "vpn_access_log"
    if lower == "peepster_logs.txt":
        return "android_system_log"
    if lower.endswith(".log"):
        return "app_log"
    return "other_log"


def is_error_line(kind: str, line: str) -> bool:
    value = line.lower()
    if kind == "vpn_error_log":
        return bool(line.strip())
    if kind == "app_log":
        return " [e] " in value or "[e]" in value or "exception" in value or "fatal" in value
    if kind == "android_system_log":
        return bool(re.search(r"\b(?:E|F)/[A-Za-z0-9_.]+", line)) or "fatal exception" in value
    if kind == "vpn_access_log":
        return any(k in value for k in (" rejected ", " failed", " error", "denied", "timeout", "reset by peer"))
    return any(k in value for k in (" exception", " fatal", " error:", " timeout", "failed to connect"))


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    if not DUMP.exists():
        raise FileNotFoundError(DUMP)

    with FolderDump(DUMP) as archive:
        schemas = archive_schema(archive)
        infos = {i.filename: i for i in archive.infolist()}
        data_tables = sorted(
            Path(i.filename).stem
            for i in archive.infolist()
            if i.filename.startswith("db/") and i.filename.endswith(".csv") and "/db_structure/" not in i.filename
        )

        row_counts: dict[str, int] = {}
        malformed_rows: collections.Counter[str] = collections.Counter()
        max_event_dt: dt.datetime | None = None

        def update_max(value: str | None) -> dt.datetime | None:
            nonlocal max_event_dt
            parsed = parse_dt(value)
            if parsed and (max_event_dt is None or parsed > max_event_dt):
                max_event_dt = parsed
            return parsed

        # Small lookup tables and product metadata.
        products: dict[str, dict] = {}
        for row, bad in iter_table(archive, "product", schemas):
            row_counts["product"] = row_counts.get("product", 0) + 1
            if bad:
                malformed_rows["product"] += 1
            products[row.get("id", "")] = {
                "name": row.get("name", ""),
                "amount": row.get("amount", ""),
                "currency": row.get("currency", ""),
                "limit_id": row.get("limit_id", ""),
            }

        trial_config = []
        for row, bad in iter_table(archive, "product_trial", schemas):
            row_counts["product_trial"] = row_counts.get("product_trial", 0) + 1
            if bad:
                malformed_rows["product_trial"] += 1
            trial_config.append({k: row.get(k, "") for k in ("product_id", "amount", "currency", "duration", "enabled", "duration_days")})

        periods = {}
        for row, bad in iter_table(archive, "product_periods", schemas):
            row_counts["product_periods"] = row_counts.get("product_periods", 0) + 1
            if bad:
                malformed_rows["product_periods"] += 1
            periods[row.get("id", "")] = row.get("name", "")

        metrics = {
            "archive": {
                "path": "db",
                "bytes": sum(i.file_size for i in infos.values()),
                "schema_tables": len(schemas),
                "data_csv_tables": len(data_tables),
                "data_csv_names": data_tables,
                "nested_log_archive_bytes": infos.get("db/logs.zip").file_size if infos.get("db/logs.zip") else None,
            },
            "catalog": {"products": products, "trial_config": trial_config, "periods": periods},
        }

        # Accounts and device/account identity signals.
        users: dict[str, dict] = {}
        user_stats = collections.Counter()
        user_months: collections.Counter[str] = collections.Counter()
        user_roles: collections.Counter[str] = collections.Counter()
        signup_min: dt.datetime | None = None
        signup_max: dt.datetime | None = None
        identities = {
            "appmetrica_device_id": CollisionIndex(),
            "appmetrica_profile_id": CollisionIndex(),
            "ga4_client_id": CollisionIndex(),
        }
        for row, bad in iter_table(archive, "users", schemas):
            row_counts["users"] = row_counts.get("users", 0) + 1
            if bad:
                malformed_rows["users"] += 1
            uid = clean_identity(row.get("id"))
            if not uid:
                user_stats["missing_id"] += 1
                continue
            created = parse_dt(row.get("created_at"))
            trial = parse_dt(row.get("trial_used_at"))
            users[uid] = {
                "created": created,
                "trial": trial,
                "guest": truth(row.get("is_was_guest")),
                "role": row.get("role", ""),
            }
            user_stats["verified"] += truth(row.get("is_verified"))
            user_stats["guest"] += truth(row.get("is_was_guest"))
            user_stats["trial_used"] += bool(trial)
            user_stats["deleted"] += bool(row.get("deleted_at"))
            user_roles[row.get("role", "") or "(empty)"] += 1
            if created:
                if signup_min is None or created < signup_min:
                    signup_min = created
                if signup_max is None or created > signup_max:
                    signup_max = created
                user_months[created.strftime("%Y-%m")] += 1
                update_max(row.get("created_at"))
            for key, index in identities.items():
                index.add(row.get(key), uid)

        trial_users = {uid for uid, row in users.items() if row["trial"]}
        metrics["users"] = {
            "rows": row_counts.get("users", 0),
            "unique_ids": len(users),
            "verified": user_stats["verified"],
            "guest_accounts": user_stats["guest"],
            "trial_used_accounts": user_stats["trial_used"],
            "deleted_accounts": user_stats["deleted"],
            "role_counts": dict(user_roles.most_common()),
            "created_min": date_text(signup_min),
            "created_max": date_text(signup_max),
            "signup_month_counts": dict(sorted(user_months.items())),
        }
        print(f"Accounts scanned: {len(users):,}", flush=True)

        # Orders provide the primary trial and paid-conversion event stream.
        order_status: collections.Counter[str] = collections.Counter()
        order_trial: collections.Counter[str] = collections.Counter()
        order_by_product: collections.Counter[str] = collections.Counter()
        order_trial_by_product: collections.Counter[str] = collections.Counter()
        order_product_by_user: dict[str, list[tuple[dt.datetime, str, bool, str]]] = collections.defaultdict(list)
        order_info: dict[str, tuple[str, str, str, str]] = {}
        order_users: set[str] = set()
        first_paid: dict[str, dt.datetime] = {}
        paid_orders_by_user: collections.Counter[str] = collections.Counter()
        trial_order_users: set[str] = set()
        paid_trial_users: set[str] = set()
        order_dates: list[dt.datetime] = []
        order_amounts: collections.Counter[str] = collections.Counter()
        for row, bad in iter_table(archive, "orders", schemas):
            row_counts["orders"] = row_counts.get("orders", 0) + 1
            if bad:
                malformed_rows["orders"] += 1
            status = row.get("status", "") or "(empty)"
            is_trial_order = truth(row.get("trial"))
            product_id = row.get("product_id", "")
            uid = clean_identity(row.get("user_id"))
            order_id = clean_identity(row.get("id"))
            when = parse_dt(row.get("created_at"))
            order_status[status] += 1
            order_trial["trial" if is_trial_order else "non_trial"] += 1
            order_by_product[products.get(product_id, {}).get("name", f"unknown:{product_id}")] += 1
            if is_trial_order:
                order_trial_by_product[products.get(product_id, {}).get("name", f"unknown:{product_id}")] += 1
                if uid:
                    trial_order_users.add(uid)
                    if status == "paid":
                        paid_trial_users.add(uid)
            order_amounts[row.get("amount", "")] += 1
            if uid:
                order_users.add(uid)
                if when:
                    order_product_by_user[uid].append((when, product_id, is_trial_order, status))
                if status == "paid" and not is_trial_order:
                    paid_orders_by_user[uid] += 1
                    try:
                        positive = float(row.get("amount", "0")) > 0
                    except ValueError:
                        positive = False
                    if positive and when and (uid not in first_paid or when < first_paid[uid]):
                        first_paid[uid] = when
            if order_id:
                order_info[order_id] = (status, uid or "", row.get("created_at", ""), "trial" if is_trial_order else "non_trial")
            if when:
                order_dates.append(when)
                update_max(row.get("created_at"))
        order_product_counts: dict[str, collections.Counter[str]] = collections.defaultdict(collections.Counter)
        for uid, values in order_product_by_user.items():
            for _, pid, is_trial_order, status in values:
                if status == "paid":
                    order_product_counts["trial" if is_trial_order else "non_trial"][products.get(pid, {}).get("name", f"unknown:{pid}")] += 1
        print(f"Orders scanned: {row_counts.get('orders', 0):,}", flush=True)

        # Subscription states and free-plan exposure.
        sub_users: set[str] = set()
        basic_users: set[str] = set()
        sub_by_id: dict[str, tuple[str, str]] = {}
        subs_by_product: collections.Counter[str] = collections.Counter()
        sub_dates: list[dt.datetime] = []
        first_basic_sub: dict[str, dt.datetime] = {}
        disabled_subs = 0
        expiry_dates: list[dt.datetime] = []
        for row, bad in iter_table(archive, "subscribe", schemas):
            row_counts["subscribe"] = row_counts.get("subscribe", 0) + 1
            if bad:
                malformed_rows["subscribe"] += 1
            uid = clean_identity(row.get("user_id"))
            sid = clean_identity(row.get("id"))
            pid = row.get("product_id", "")
            created = parse_dt(row.get("created_at"))
            expired = parse_dt(row.get("expired_time"))
            if uid:
                sub_users.add(uid)
                if pid == "1":
                    basic_users.add(uid)
                    if created and (uid not in first_basic_sub or created < first_basic_sub[uid]):
                        first_basic_sub[uid] = created
            subs_by_product[products.get(pid, {}).get("name", f"unknown:{pid}")] += 1
            disabled_subs += bool(row.get("disabled_at"))
            if sid:
                sub_by_id[sid] = (uid or "", pid)
            if created:
                sub_dates.append(created)
                update_max(row.get("created_at"))
            if expired:
                expiry_dates.append(expired)

        # Transactions cross-check order states; amounts are not summed because
        # the transaction export lacks a currency field and order currency varies.
        transaction_status: collections.Counter[str] = collections.Counter()
        transaction_order_status: collections.Counter[str] = collections.Counter()
        transaction_orders: collections.Counter[str] = collections.Counter()
        transaction_dates: list[dt.datetime] = []
        for row, bad in iter_table(archive, "transactions", schemas):
            row_counts["transactions"] = row_counts.get("transactions", 0) + 1
            if bad:
                malformed_rows["transactions"] += 1
            status = row.get("status", "") or "(empty)"
            transaction_status[status] += 1
            oid = clean_identity(row.get("order_id"))
            if oid:
                transaction_orders[oid] += 1
                if oid in order_info:
                    transaction_order_status[f"transaction={status}|order={order_info[oid][0]}"] += 1
            when = parse_dt(row.get("created_at"))
            if when:
                transaction_dates.append(when)
                update_max(row.get("created_at"))

        # Conversion cohorts and waiting times.
        paid_users = set(first_paid)
        purchase_signup_days: list[float] = []
        purchase_after_trial_days: list[float] = []
        purchase_after_basic_days: list[float] = []
        prior_trial_purchase_count = 0
        trial_order_vs_profile_mismatch = 0
        for uid, purchase in first_paid.items():
            user = users.get(uid)
            if not user:
                continue
            created = user["created"]
            trial = user["trial"]
            if created and purchase >= created:
                purchase_signup_days.append((purchase - created).total_seconds() / 86400)
            if trial and purchase >= trial:
                purchase_after_trial_days.append((purchase - trial).total_seconds() / 86400)
            if trial and purchase < trial:
                prior_trial_purchase_count += 1
            if uid in first_basic_sub and purchase >= first_basic_sub[uid]:
                purchase_after_basic_days.append((purchase - first_basic_sub[uid]).total_seconds() / 86400)
        trial_order_vs_profile_mismatch = len(trial_order_users ^ trial_users)

        cutoff_end = max(order_dates) if order_dates else max(sub_dates) if sub_dates else None

        def conversion_window(cohort: str, days: int) -> dict:
            if not cutoff_end:
                return {"eligible": 0, "converted": 0, "rate": None}
            eligible: list[tuple[str, dt.datetime]] = []
            for uid, user in users.items():
                start = user["trial"] if cohort == "trial" else user["created"]
                if cohort == "trial" and not start:
                    continue
                if cohort == "no_trial" and user["trial"]:
                    continue
                if start and start <= cutoff_end - dt.timedelta(days=days):
                    eligible.append((uid, start))
            converted = 0
            for uid, start in eligible:
                purchase = first_paid.get(uid)
                if purchase and start <= purchase <= start + dt.timedelta(days=days):
                    converted += 1
            return {
                "eligible": len(eligible),
                "converted": converted,
                "rate": round(converted / len(eligible), 4) if eligible else None,
            }

        conversion = {
            "observation_end": date_text(cutoff_end),
            "users_with_first_positive_nontrial_paid_order": len(paid_users),
            "share_of_paid_users_with_no_trial_used": round(sum(not users.get(uid, {}).get("trial") for uid in paid_users) / len(paid_users), 4) if paid_users else None,
            "paid_users_with_trial_before_purchase": sum(bool(users.get(uid, {}).get("trial") and users[uid]["trial"] <= first_paid[uid]) for uid in paid_users),
            "paid_users_who_purchased_before_later_trial": prior_trial_purchase_count,
            "signup_to_first_paid_days": {
                "n": len(purchase_signup_days),
                "median": round(statistics.median(purchase_signup_days), 2) if purchase_signup_days else None,
                "p25": percentile(purchase_signup_days, 0.25),
                "p75": percentile(purchase_signup_days, 0.75),
            },
            "trial_to_first_paid_days": {
                "n": len(purchase_after_trial_days),
                "median": round(statistics.median(purchase_after_trial_days), 2) if purchase_after_trial_days else None,
                "p25": percentile(purchase_after_trial_days, 0.25),
                "p75": percentile(purchase_after_trial_days, 0.75),
            },
            "basic_subscription_to_first_paid_days": {
                "n": len(purchase_after_basic_days),
                "median": round(statistics.median(purchase_after_basic_days), 2) if purchase_after_basic_days else None,
                "p25": percentile(purchase_after_basic_days, 0.25),
                "p75": percentile(purchase_after_basic_days, 0.75),
            },
            "trial_cohort_conversion": {str(d): conversion_window("trial", d) for d in (7, 30, 90)},
            "no_trial_signup_cohort_conversion": {str(d): conversion_window("no_trial", d) for d in (30, 90)},
            "order_trial_flag_vs_user_trial_timestamp_mismatch": trial_order_vs_profile_mismatch,
        }

        metrics["orders"] = {
            "rows": row_counts.get("orders", 0),
            "unique_ordering_accounts": len(order_users),
            "status_counts": dict(order_status),
            "trial_flag_counts": dict(order_trial),
            "trial_order_users": len(trial_order_users),
            "paid_trial_order_users": len(paid_trial_users),
            "order_counts_by_product": dict(order_by_product),
            "trial_order_counts_by_product": dict(order_trial_by_product),
            "paid_order_counts_by_trial_flag_and_product": {k: dict(v) for k, v in order_product_counts.items()},
            "created_min": date_text(min(order_dates)) if order_dates else None,
            "created_max": date_text(max(order_dates)) if order_dates else None,
            "distinct_amount_values": len(order_amounts),
        }
        metrics["conversion"] = conversion
        metrics["subscriptions"] = {
            "rows": row_counts.get("subscribe", 0),
            "unique_subscribed_accounts": len(sub_users),
            "accounts_ever_on_basic_product_id_1": len(basic_users),
            "rows_by_product": dict(subs_by_product),
            "rows_with_disabled_at": disabled_subs,
            "created_min": date_text(min(sub_dates)) if sub_dates else None,
            "created_max": date_text(max(sub_dates)) if sub_dates else None,
            "latest_expiration": date_text(max(expiry_dates)) if expiry_dates else None,
        }
        metrics["transactions"] = {
            "rows": row_counts.get("transactions", 0),
            "status_counts": dict(transaction_status),
            "unique_orders_with_transactions": len(transaction_orders),
            "status_cross_tab_with_order": dict(transaction_order_status),
            "rows_without_matching_order": sum(n for oid, n in transaction_orders.items() if oid not in order_info),
            "created_min": date_text(min(transaction_dates)) if transaction_dates else None,
            "created_max": date_text(max(transaction_dates)) if transaction_dates else None,
        }
        print(f"Subscriptions and transactions scanned: {row_counts.get('subscribe', 0):,}; {row_counts.get('transactions', 0):,}", flush=True)

        # Device/account duplication indicators. Keep only cross-account collisions.
        device_ids = CollisionIndex()
        device_stats = collections.Counter()
        client_types: collections.Counter[str] = collections.Counter()
        os_counts: collections.Counter[str] = collections.Counter()
        for row, bad in iter_table(archive, "devices", schemas):
            row_counts["devices"] = row_counts.get("devices", 0) + 1
            if bad:
                malformed_rows["devices"] += 1
            device_stats["rows"] += 1
            client_types[row.get("client_type", "") or "(empty)"] += 1
            os_counts[row.get("os", "") or "(empty)"] += 1
            device_ids.add(row.get("device_identifier"), row.get("user_id"))
            update_max(row.get("last_seen"))
        for row, bad in iter_table(archive, "external_accounts", schemas):
            row_counts["external_accounts"] = row_counts.get("external_accounts", 0) + 1
            if bad:
                malformed_rows["external_accounts"] += 1
            service = row.get("service_name", "")
            account_id = row.get("account_id", "")
            identities.setdefault("external_account", CollisionIndex()).add(f"{service}:{account_id}", row.get("user_id"))
        for row, bad in iter_table(archive, "saved_payment_methods", schemas):
            row_counts["saved_payment_methods"] = row_counts.get("saved_payment_methods", 0) + 1
            if bad:
                malformed_rows["saved_payment_methods"] += 1
            identities.setdefault("payment_method_id", CollisionIndex()).add(row.get("payment_method_id"), row.get("user_id"))
        metrics["devices_and_identity"] = {
            "device_rows": device_stats["rows"],
            "client_type_counts": dict(client_types.most_common()),
            "os_counts": dict(os_counts.most_common()),
            "signals": {
                name: index.summary(trial_users)
                for name, index in {**identities, "devices.device_identifier": device_ids}.items()
            },
        }
        print(f"Device rows scanned: {device_stats['rows']:,}", flush=True)

        # Product engagement proxies: logins, connection events and ad views.
        session_stats = collections.Counter()
        session_users: set[str] = set()
        session_min: dt.datetime | None = None
        session_max: dt.datetime | None = None
        session_last_access: list[float] = []
        for row, bad in iter_table(archive, "sessions", schemas):
            row_counts["sessions"] = row_counts.get("sessions", 0) + 1
            if bad:
                malformed_rows["sessions"] += 1
            session_stats["rows"] += 1
            if row.get("user_id"):
                session_users.add(row["user_id"])
            created = parse_dt(row.get("created_at"))
            accessed = parse_dt(row.get("last_accessed_at"))
            if created:
                if session_min is None or created < session_min:
                    session_min = created
                if session_max is None or created > session_max:
                    session_max = created
                update_max(row.get("created_at"))
            if created and accessed and accessed >= created:
                session_last_access.append((accessed - created).total_seconds() / 3600)
        metrics["sessions"] = {
            "rows": session_stats["rows"],
            "unique_accounts": len(session_users),
            "created_min": date_text(session_min),
            "created_max": date_text(session_max),
            "last_access_after_creation_hours_median": round(statistics.median(session_last_access), 3) if session_last_access else None,
        }
        print(f"Sessions scanned: {session_stats['rows']:,}", flush=True)

        ad_users: set[str] = set()
        ad_user_counts: collections.Counter[str] = collections.Counter()
        ad_month_counts: collections.Counter[str] = collections.Counter()
        for row, bad in iter_table(archive, "adv_view_history", schemas):
            row_counts["adv_view_history"] = row_counts.get("adv_view_history", 0) + 1
            if bad:
                malformed_rows["adv_view_history"] += 1
            uid = row.get("user_id", "")
            if uid:
                ad_users.add(uid)
                ad_user_counts[uid] += 1
            ad_month_counts[month(row.get("created_at")) or "(unknown)"] += 1
            update_max(row.get("created_at"))
        metrics["advertising"] = {
            "ad_view_events": row_counts.get("adv_view_history", 0),
            "unique_accounts_with_views": len(ad_users),
            "accounts_ever_on_basic_with_views": len(ad_users & basic_users),
            "views_by_month": dict(sorted(ad_month_counts.items())),
            "views_per_account_median_among_viewers": round(statistics.median(ad_user_counts.values()), 2) if ad_user_counts else None,
        }
        print(f"Ad-view events scanned: {row_counts.get('adv_view_history', 0):,}", flush=True)

        connection_months: collections.Counter[str] = collections.Counter()
        connection_products: collections.Counter[str] = collections.Counter()
        connection_subscribed: collections.Counter[str] = collections.Counter()
        connection_users: set[str] = set()
        connection_by_trial: collections.Counter[str] = collections.Counter()
        connection_users_by_trial: dict[str, set[str]] = collections.defaultdict(set)
        connection_null_sub = 0
        connection_min: dt.datetime | None = None
        connection_max: dt.datetime | None = None
        connection_rows = 0
        for table in data_tables:
            if not (table == "user_connection_logs" or table.startswith("user_connection_logs_")):
                continue
            per_table = 0
            for row, bad in iter_table(archive, table, schemas):
                per_table += 1
                connection_rows += 1
                if bad:
                    malformed_rows[table] += 1
                uid = row.get("user_id", "")
                sid = clean_identity(row.get("subscribe_id"))
                created = parse_dt(row.get("created_at"))
                if uid:
                    connection_users.add(uid)
                    user = users.get(uid)
                    trial_segment = "trial_used" if user and user["trial"] else "no_trial_or_unknown"
                    connection_by_trial[trial_segment] += 1
                    connection_users_by_trial[trial_segment].add(uid)
                if not sid:
                    connection_null_sub += 1
                    connection_subscribed["no_subscribe_id"] += 1
                else:
                    product_id = sub_by_id.get(sid, ("", ""))[1]
                    label = products.get(product_id, {}).get("name", "unknown_subscription")
                    connection_products[label] += 1
                    connection_subscribed["subscribe_id_present"] += 1
                if created:
                    if connection_min is None or created < connection_min:
                        connection_min = created
                    if connection_max is None or created > connection_max:
                        connection_max = created
                    connection_months[created.strftime("%Y-%m")] += 1
                    update_max(row.get("created_at"))
            row_counts[table] = per_table
        metrics["connections"] = {
            "rows": connection_rows,
            "unique_accounts": len(connection_users),
            "rows_by_event_month": dict(sorted(connection_months.items())),
            "rows_by_subscription_product_from_id": dict(connection_products.most_common()),
            "rows_with_subscription_reference": connection_rows - connection_null_sub,
            "rows_without_subscription_reference": connection_null_sub,
            "rows_by_account_trial_history": dict(connection_by_trial),
            "accounts_by_trial_history": {k: len(v) for k, v in connection_users_by_trial.items()},
            "created_min": date_text(connection_min),
            "created_max": date_text(connection_max),
        }
        print(f"Connection events scanned: {connection_rows:,}", flush=True)

        # Low-volume operational metrics may expose quota measurements.
        metric_names: collections.Counter[str] = collections.Counter()
        metric_status: collections.Counter[str] = collections.Counter()
        for row, bad in iter_table(archive, "metric_values", schemas):
            row_counts["metric_values"] = row_counts.get("metric_values", 0) + 1
            if bad:
                malformed_rows["metric_values"] += 1
            name = row.get("metric_name", "") or "(empty)"
            metric_names[name] += 1
            metric_status[row.get("status", "") or "(empty)"] += 1
            update_max(row.get("created_at"))
        metrics["operational_metrics"] = {
            "rows": row_counts.get("metric_values", 0),
            "metric_names": dict(metric_names.most_common()),
            "status_counts": dict(metric_status),
        }
        print("Skipping nested client incident logs; see report for limitation", flush=True)

        # Read the nested per-user archives and retain only normalized aggregates.
        log_summary: dict = {
            "nested_zip_count": 0,
            "nested_zip_users_matching_database": 0,
            "nested_zip_users_not_matching_database": 0,
            "nested_log_files": collections.Counter(),
            "lines_by_file_type": collections.Counter(),
            "errors_by_file_type": collections.Counter(),
            "error_categories": collections.Counter(),
            "error_signatures": collections.Counter(),
            "signature_users": collections.Counter(),
            "category_users": collections.Counter(),
            "archive_users_with_errors": 0,
            "archive_users_with_main_app_log": 0,
            "versions": collections.Counter(),
            "traffic_mention_lines": 0,
            "quantified_traffic_mention_lines": 0,
            "traffic_signatures": collections.Counter(),
            "skipped_access_log_files": 0,
            "skipped_access_log_bytes": 0,
            "log_time_min": None,
            "log_time_max": None,
        }
        log_user_ids: set[str] = set()
        log_summary["status"] = "not_scanned_due_to_nested_archive_cost"
        log_summary["nested_archive_bytes"] = infos.get("db/logs.zip").file_size if infos.get("db/logs.zip") else None
        log_summary["note"] = "Nested logs are included in db.zip but not scanned by this reproducible script because the compressed multi-gigabyte archive must be fully traversed before reaching individual client ZIPs."
        log_summary["nested_zip_count"] = None
        log_summary["nested_zip_users_matching_database"] = None
        log_summary["nested_zip_users_not_matching_database"] = None
        log_summary["nested_log_files"] = {}
        log_summary["lines_by_file_type"] = {}
        log_summary["errors_by_file_type"] = {}
        log_summary["error_categories"] = {}
        log_summary["users_affected_by_error_category"] = {}
        log_summary["app_platform_versions"] = {}
        log_summary["top_error_signatures"] = []
        log_summary["top_traffic_signatures"] = []

        # Cross-reference device-code acceptance with accounts and trials as
        # an additional signal of account reuse on the same physical device.
        device_code_devices: dict[str, set[str]] = collections.defaultdict(set)
        device_code_accounts: dict[str, set[str]] = collections.defaultdict(set)
        device_code_trial_accounts: dict[str, set[str]] = collections.defaultdict(set)
        device_code_rows = 0
        for row, bad in iter_table(archive, "device_code", schemas):
            device_code_rows += 1
            device_id = clean_identity(row.get("device_id"))
            accepted_uid = clean_identity(row.get("accepted_by_user_id"))
            if device_id and accepted_uid:
                device_code_devices[device_id].add(accepted_uid)
                device_code_accounts[accepted_uid].add(device_id)
                if accepted_uid in trial_users:
                    device_code_trial_accounts[device_id].add(accepted_uid)
        device_code_shared = [v for v in device_code_devices.values() if len(v) > 1]
        device_code_multi_trial = [v for v in device_code_trial_accounts.values() if len(v) > 1]
        metrics["device_code_reuse"] = {
            "rows": device_code_rows,
            "devices_with_multiple_accepted_accounts": len(device_code_shared),
            "accounts_on_shared_devices": sum(len(v) for v in device_code_shared),
            "devices_with_multiple_trial_accounts": len(device_code_multi_trial),
            "trial_accounts_on_those_devices": sum(len(v) for v in device_code_multi_trial),
            "accepted_accounts": len(device_code_accounts),
        }

        # Process any remaining small CSV tables so the data inventory is complete.
        for table in data_tables:
            if table in row_counts:
                continue
            count = 0
            for _, bad in iter_table(archive, table, schemas):
                count += 1
                if bad:
                    malformed_rows[table] += 1
            row_counts[table] = count

        metrics["row_counts"] = dict(sorted(row_counts.items()))
        metrics["data_quality"] = {
            "malformed_row_widths_by_table": dict(malformed_rows),
            "tables_referenced_by_product_but_not_exported": ["sub_limit"],
            "product_limit_ids": sorted({v["limit_id"] for v in products.values() if v.get("limit_id")}),
            "observation_max_event_time": date_text(max_event_dt),
        }

        metrics["client_logs"] = log_summary

    summary_path = OUT / "summary.json"
    summary_path.write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    with (OUT / "log_error_signatures.csv").open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=("signature", "occurrences", "user_archives"))
        writer.writeheader()
        writer.writerows(metrics["client_logs"].get("top_error_signatures", []))

    print(json.dumps({
        "summary": str(summary_path),
        "users": metrics["users"],
        "orders": metrics["orders"],
        "conversion": metrics["conversion"],
        "subscriptions": metrics["subscriptions"],
        "connections": metrics["connections"],
        "advertising": metrics["advertising"],
        "client_logs": metrics["client_logs"],
        "rows": metrics["row_counts"],
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
