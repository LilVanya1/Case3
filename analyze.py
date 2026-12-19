#!/usr/bin/env python3
"""Aggregate analysis of the PipsterVPN server DB dump (db/*.csv).

Tables are semicolon-delimited, usually without a header; field names come from
db/db_structure. Only aggregates are written to data/summary.json, never raw
records or identifiers. Client logs are handled separately by scan_logs.py.
"""

from __future__ import annotations

import csv
import datetime as dt
import json
import re
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterator, NamedTuple

ROOT = Path(__file__).resolve().parent
DUMP = ROOT / "db"
OUT = ROOT / "data"

TRUTHY = frozenset({"t", "true", "1", "yes"})
BLANK = frozenset({"", "null", "none", "nil", "n/a", "na", "0"})
YEAR_MONTH = re.compile(r"(\d{4})-(\d{2})")
DAY = dt.timedelta(days=1)


# --------------------------------------------------------------------------- helpers

def flag(value: str | None) -> bool:
    return (value or "").strip().lower() in TRUTHY


def real_id(value: str | None) -> str | None:
    """Return the stripped identifier, or None for blank/placeholder values."""
    text = (value or "").strip()
    return None if text.lower() in BLANK else text


def parse_ts(value: str | None) -> dt.datetime | None:
    # Source mixes naive and +03 timestamps; all are one business zone, so wall time is kept.
    text = (value or "").strip()
    if text.lower() in BLANK:
        return None
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def fmt_ts(value: dt.datetime | None) -> str | None:
    return value.isoformat(sep=" ", timespec="seconds") if value else None


def year_month(value: str | None) -> str | None:
    found = YEAR_MONTH.search(value or "")
    return f"{found[1]}-{found[2]}" if found else None


def quantile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q
    low = int(pos)
    high = min(low + 1, len(ordered) - 1)
    return round(ordered[low] + (ordered[high] - ordered[low]) * (pos - low), 2)


def gap_stats(days: list[float]) -> dict:
    return {
        "n": len(days),
        "median": round(statistics.median(days), 2) if days else None,
        "p25": quantile(days, 0.25),
        "p75": quantile(days, 0.75),
    }


def median_or_none(values, digits: int):
    values = list(values)
    return round(statistics.median(values), digits) if values else None


def product_name(products: dict[str, dict], pid: str, default: str | None = None) -> str:
    return products.get(pid, {}).get("name", default if default is not None else f"unknown:{pid}")


class Span:
    """Tracks the earliest and latest timestamp seen."""

    def __init__(self) -> None:
        self.lo: dt.datetime | None = None
        self.hi: dt.datetime | None = None

    def add(self, when: dt.datetime | None) -> None:
        if when is None:
            return
        if self.lo is None or when < self.lo:
            self.lo = when
        if self.hi is None or when > self.hi:
            self.hi = when

    def bounds(self) -> dict:
        return {"created_min": fmt_ts(self.lo), "created_max": fmt_ts(self.hi)}


class ShareTracker:
    """Finds keys (device id, payment method, ...) used by more than one account."""

    def __init__(self) -> None:
        self.first_owner: dict[str, str] = {}
        self.shared: dict[str, set[str]] = {}

    def add(self, key: str | None, account: str | None) -> None:
        key, account = real_id(key), real_id(account)
        if key is None or account is None:
            return
        group = self.shared.get(key)
        if group is not None:
            group.add(account)
            return
        owner = self.first_owner.setdefault(key, account)
        if owner != account:
            self.shared[key] = {owner, account}

    def report(self, trial_accounts: set[str]) -> dict:
        trial_overlap = [len(g & trial_accounts) for g in self.shared.values()]
        multi_trial = [n for n in trial_overlap if n >= 2]
        return {
            "distinct_nonempty_keys": len(self.first_owner),
            "keys_shared_by_multiple_accounts": len(self.shared),
            "accounts_on_shared_keys": sum(len(g) for g in self.shared.values()),
            "shared_keys_with_2plus_trial_accounts": len(multi_trial),
            "trial_accounts_on_shared_keys_with_2plus_trials": sum(multi_trial),
        }


class Account(NamedTuple):
    created: dt.datetime | None
    trial: dt.datetime | None


# --------------------------------------------------------------------------- dump access

class Dump:
    """Streams rows of the unpacked DB export as {field: value} dicts."""

    def __init__(self, root: Path) -> None:
        if not root.exists():
            raise FileNotFoundError(root)
        self.root = root
        self.total_bytes = sum(p.stat().st_size for p in root.rglob("*") if p.is_file())
        self.tables = sorted(p.stem for p in root.glob("*.csv"))
        self.schemas = self._read_schemas()
        self.row_counts: dict[str, int] = {}
        self.malformed: Counter[str] = Counter()

    def _read_schemas(self) -> dict[str, list[str]]:
        schemas = {}
        for path in sorted((self.root / "db_structure").glob("*.csv")):
            with path.open(encoding="utf-8-sig", newline="") as fh:
                schemas[path.stem] = next(csv.reader(fh, delimiter=";"), [])
        return schemas

    def size_of(self, name: str) -> int | None:
        path = self.root / name
        return path.stat().st_size if path.exists() else None

    def rows(self, table: str) -> Iterator[dict[str, str]]:
        base = "user_connection_logs" if table.startswith("user_connection_logs_") else table
        fields = self.schemas.get(base, [])
        count = 0
        try:
            with (self.root / f"{table}.csv").open(encoding="utf-8-sig", errors="replace", newline="") as fh:
                for index, raw in enumerate(csv.reader(fh, delimiter=";")):
                    if index == 0 and raw == fields:
                        continue
                    count += 1
                    if len(raw) != len(fields):
                        self.malformed[table] += 1
                    yield dict(zip(fields, raw))
        finally:
            self.row_counts[table] = count


# --------------------------------------------------------------------------- scans

def scan_catalog(dump: Dump) -> dict:
    products = {
        r.get("id", ""): {k: r.get(k, "") for k in ("name", "amount", "currency", "limit_id")}
        for r in dump.rows("product")
    }
    trial_config = [
        {k: r.get(k, "") for k in ("product_id", "amount", "currency", "duration", "enabled", "duration_days")}
        for r in dump.rows("product_trial")
    ]
    periods = {r.get("id", ""): r.get("name", "") for r in dump.rows("product_periods")}
    return {"products": products, "trial_config": trial_config, "periods": periods}


def scan_users(dump: Dump, trackers: dict[str, ShareTracker], latest: Span):
    accounts: dict[str, Account] = {}
    totals = Counter()
    roles: Counter[str] = Counter()
    by_month: Counter[str] = Counter()
    signup = Span()

    for r in dump.rows("users"):
        uid = real_id(r.get("id"))
        if uid is None:
            continue
        created, trial = parse_ts(r.get("created_at")), parse_ts(r.get("trial_used_at"))
        accounts[uid] = Account(created, trial)
        totals["verified"] += flag(r.get("is_verified"))
        totals["guest"] += flag(r.get("is_was_guest"))
        totals["trial"] += trial is not None
        totals["deleted"] += bool(r.get("deleted_at"))
        roles[r.get("role", "") or "(empty)"] += 1
        if created:
            signup.add(created)
            latest.add(created)
            by_month[created.strftime("%Y-%m")] += 1
        for column, tracker in trackers.items():
            tracker.add(r.get(column), uid)

    report = {
        "rows": dump.row_counts["users"],
        "unique_ids": len(accounts),
        "verified": totals["verified"],
        "guest_accounts": totals["guest"],
        "trial_used_accounts": totals["trial"],
        "deleted_accounts": totals["deleted"],
        "role_counts": dict(roles.most_common()),
        "created_min": fmt_ts(signup.lo),
        "created_max": fmt_ts(signup.hi),
        "signup_month_counts": dict(sorted(by_month.items())),
    }
    return accounts, report


class OrderBook:
    """Accumulates order-level facts: statuses, trial usage and first real payment."""

    def __init__(self, products: dict[str, dict]) -> None:
        self.products = products
        self.status_by_id: dict[str, str] = {}
        self.status_counts: Counter[str] = Counter()
        self.trial_flag_counts: Counter[str] = Counter()
        self.per_product: Counter[str] = Counter()
        self.trial_per_product: Counter[str] = Counter()
        self.paid_per_product: dict[str, Counter[str]] = defaultdict(Counter)
        self.amounts: set[str] = set()
        self.buyers: set[str] = set()
        self.trial_takers: set[str] = set()
        self.trial_payers: set[str] = set()
        self.first_paid: dict[str, dt.datetime] = {}
        self.span = Span()

    def feed(self, r: dict[str, str], latest: Span) -> None:
        status = r.get("status", "") or "(empty)"
        is_trial = flag(r.get("trial"))
        paid = status == "paid"
        uid = real_id(r.get("user_id"))
        oid = real_id(r.get("id"))
        when = parse_ts(r.get("created_at"))
        name = product_name(self.products, r.get("product_id", ""))

        self.status_counts[status] += 1
        self.trial_flag_counts["trial" if is_trial else "non_trial"] += 1
        self.per_product[name] += 1
        self.amounts.add(r.get("amount", ""))
        if oid:
            self.status_by_id[oid] = status
        if when:
            self.span.add(when)
            latest.add(when)
        if is_trial:
            self.trial_per_product[name] += 1
            if uid:
                self.trial_takers.add(uid)
                if paid:
                    self.trial_payers.add(uid)
        if not uid:
            return
        self.buyers.add(uid)
        if not when:
            return
        if paid:
            self.paid_per_product["trial" if is_trial else "non_trial"][name] += 1
            if not is_trial and self._is_positive(r.get("amount", "0")):
                known = self.first_paid.get(uid)
                if known is None or when < known:
                    self.first_paid[uid] = when

    @staticmethod
    def _is_positive(amount: str) -> bool:
        try:
            return float(amount) > 0
        except ValueError:
            return False

    def report(self, row_total: int) -> dict:
        return {
            "rows": row_total,
            "unique_ordering_accounts": len(self.buyers),
            "status_counts": dict(self.status_counts),
            "trial_flag_counts": dict(self.trial_flag_counts),
            "trial_order_users": len(self.trial_takers),
            "paid_trial_order_users": len(self.trial_payers),
            "order_counts_by_product": dict(self.per_product),
            "trial_order_counts_by_product": dict(self.trial_per_product),
            "paid_order_counts_by_trial_flag_and_product": {k: dict(v) for k, v in self.paid_per_product.items()},
            **self.span.bounds(),
            "distinct_amount_values": len(self.amounts),
        }


def scan_orders(dump: Dump, products: dict[str, dict], latest: Span) -> OrderBook:
    book = OrderBook(products)
    for r in dump.rows("orders"):
        book.feed(r, latest)
    return book


def scan_subscriptions(dump: Dump, products: dict[str, dict], latest: Span) -> dict:
    subscribers: set[str] = set()
    basic_holders: set[str] = set()
    first_basic: dict[str, dt.datetime] = {}
    product_of: dict[str, str] = {}
    per_product: Counter[str] = Counter()
    created_span = Span()
    last_expiry = Span()
    disabled = 0

    for r in dump.rows("subscribe"):
        uid, sid = real_id(r.get("user_id")), real_id(r.get("id"))
        pid = r.get("product_id", "")
        created = parse_ts(r.get("created_at"))
        per_product[product_name(products, pid)] += 1
        disabled += bool(r.get("disabled_at"))
        last_expiry.add(parse_ts(r.get("expired_time")))
        created_span.add(created)
        latest.add(created)
        if sid:
            product_of[sid] = pid
        if uid:
            subscribers.add(uid)
            if pid == "1":
                basic_holders.add(uid)
                if created and (uid not in first_basic or created < first_basic[uid]):
                    first_basic[uid] = created

    return {
        "product_of": product_of,
        "basic_holders": basic_holders,
        "first_basic": first_basic,
        "created": created_span,
        "report": {
            "rows": dump.row_counts["subscribe"],
            "unique_subscribed_accounts": len(subscribers),
            "accounts_ever_on_basic_product_id_1": len(basic_holders),
            "rows_by_product": dict(per_product),
            "rows_with_disabled_at": disabled,
            **created_span.bounds(),
            "latest_expiration": fmt_ts(last_expiry.hi),
        },
    }


def scan_transactions(dump: Dump, order_status: dict[str, str], latest: Span) -> dict:
    statuses: Counter[str] = Counter()
    crosstab: Counter[str] = Counter()
    per_order: Counter[str] = Counter()
    span = Span()

    for r in dump.rows("transactions"):
        status = r.get("status", "") or "(empty)"
        statuses[status] += 1
        oid = real_id(r.get("order_id"))
        if oid:
            per_order[oid] += 1
            if oid in order_status:
                crosstab[f"transaction={status}|order={order_status[oid]}"] += 1
        when = parse_ts(r.get("created_at"))
        span.add(when)
        latest.add(when)

    return {
        "rows": dump.row_counts["transactions"],
        "status_counts": dict(statuses),
        "unique_orders_with_transactions": len(per_order),
        "status_cross_tab_with_order": dict(crosstab),
        "rows_without_matching_order": sum(n for oid, n in per_order.items() if oid not in order_status),
        **span.bounds(),
    }


def conversion_window(accounts: dict[str, Account], first_paid: dict[str, dt.datetime],
                      end: dt.datetime | None, cohort: str, days: int) -> dict:
    if end is None:
        return {"eligible": 0, "converted": 0, "rate": None}
    horizon = end - dt.timedelta(days=days)
    length = dt.timedelta(days=days)
    eligible = converted = 0
    for uid, acc in accounts.items():
        start = acc.trial if cohort == "trial" else (None if acc.trial else acc.created)
        if start is None or start > horizon:
            continue
        eligible += 1
        bought = first_paid.get(uid)
        if bought is not None and start <= bought <= start + length:
            converted += 1
    return {
        "eligible": eligible,
        "converted": converted,
        "rate": round(converted / eligible, 4) if eligible else None,
    }


def build_conversion(accounts: dict[str, Account], book: OrderBook,
                     first_basic: dict[str, dt.datetime], sub_created: Span) -> dict:
    paid = book.first_paid
    from_signup: list[float] = []
    from_trial: list[float] = []
    from_basic: list[float] = []
    bought_before_trial = 0
    trial_first = 0
    without_trial = 0

    for uid, bought in paid.items():
        acc = accounts.get(uid)
        if acc is None or acc.trial is None:
            without_trial += 1
        elif acc.trial <= bought:
            trial_first += 1
        if acc is None:
            continue
        if acc.created and bought >= acc.created:
            from_signup.append((bought - acc.created) / DAY)
        if acc.trial:
            if bought >= acc.trial:
                from_trial.append((bought - acc.trial) / DAY)
            else:
                bought_before_trial += 1
        basic = first_basic.get(uid)
        if basic is not None and bought >= basic:
            from_basic.append((bought - basic) / DAY)

    end = book.span.hi or sub_created.hi
    trial_accounts = {uid for uid, acc in accounts.items() if acc.trial}
    return {
        "observation_end": fmt_ts(end),
        "users_with_first_positive_nontrial_paid_order": len(paid),
        "share_of_paid_users_with_no_trial_used": round(without_trial / len(paid), 4) if paid else None,
        "paid_users_with_trial_before_purchase": trial_first,
        "paid_users_who_purchased_before_later_trial": bought_before_trial,
        "signup_to_first_paid_days": gap_stats(from_signup),
        "trial_to_first_paid_days": gap_stats(from_trial),
        "basic_subscription_to_first_paid_days": gap_stats(from_basic),
        "trial_cohort_conversion": {str(d): conversion_window(accounts, paid, end, "trial", d) for d in (7, 30, 90)},
        "no_trial_signup_cohort_conversion": {str(d): conversion_window(accounts, paid, end, "no_trial", d) for d in (30, 90)},
        "order_trial_flag_vs_user_trial_timestamp_mismatch": len(book.trial_takers ^ trial_accounts),
    }


def scan_identity(dump: Dump, trackers: dict[str, ShareTracker], trial_accounts: set[str], latest: Span) -> dict:
    device_keys = ShareTracker()
    external = ShareTracker()
    payment = ShareTracker()
    client_types: Counter[str] = Counter()
    systems: Counter[str] = Counter()

    for r in dump.rows("devices"):
        client_types[r.get("client_type", "") or "(empty)"] += 1
        systems[r.get("os", "") or "(empty)"] += 1
        device_keys.add(r.get("device_identifier"), r.get("user_id"))
        latest.add(parse_ts(r.get("last_seen")))
    for r in dump.rows("external_accounts"):
        external.add(f"{r.get('service_name', '')}:{r.get('account_id', '')}", r.get("user_id"))
    for r in dump.rows("saved_payment_methods"):
        payment.add(r.get("payment_method_id"), r.get("user_id"))

    signals = {
        **trackers,
        "external_account": external,
        "payment_method_id": payment,
        "devices.device_identifier": device_keys,
    }
    return {
        "device_rows": dump.row_counts["devices"],
        "client_type_counts": dict(client_types.most_common()),
        "os_counts": dict(systems.most_common()),
        "signals": {name: tracker.report(trial_accounts) for name, tracker in signals.items()},
    }


def scan_sessions(dump: Dump, latest: Span) -> dict:
    users: set[str] = set()
    span = Span()
    lifetimes_h: list[float] = []

    for r in dump.rows("sessions"):
        if r.get("user_id"):
            users.add(r["user_id"])
        created, accessed = parse_ts(r.get("created_at")), parse_ts(r.get("last_accessed_at"))
        span.add(created)
        latest.add(created)
        if created and accessed and accessed >= created:
            lifetimes_h.append((accessed - created).total_seconds() / 3600)

    return {
        "rows": dump.row_counts["sessions"],
        "unique_accounts": len(users),
        **span.bounds(),
        "last_access_after_creation_hours_median": median_or_none(lifetimes_h, 3),
    }


def scan_ads(dump: Dump, basic_holders: set[str], latest: Span) -> dict:
    views: Counter[str] = Counter()
    months: Counter[str] = Counter()

    for r in dump.rows("adv_view_history"):
        if r.get("user_id"):
            views[r["user_id"]] += 1
        months[year_month(r.get("created_at")) or "(unknown)"] += 1
        latest.add(parse_ts(r.get("created_at")))

    return {
        "ad_view_events": dump.row_counts["adv_view_history"],
        "unique_accounts_with_views": len(views),
        "accounts_ever_on_basic_with_views": len(views.keys() & basic_holders),
        "views_by_month": dict(sorted(months.items())),
        "views_per_account_median_among_viewers": median_or_none(views.values(), 2),
    }


def scan_connections(dump: Dump, products: dict[str, dict], product_of: dict[str, str],
                     accounts: dict[str, Account], latest: Span) -> dict:
    months: Counter[str] = Counter()
    by_product: Counter[str] = Counter()
    rows_by_segment: Counter[str] = Counter()
    users_by_segment: dict[str, set[str]] = defaultdict(set)
    all_users: set[str] = set()
    span = Span()
    total = without_ref = 0

    for table in dump.tables:
        if not table.startswith("user_connection_logs"):
            continue
        for r in dump.rows(table):
            total += 1
            uid = r.get("user_id", "")
            if uid:
                all_users.add(uid)
                acc = accounts.get(uid)
                segment = "trial_used" if acc and acc.trial else "no_trial_or_unknown"
                rows_by_segment[segment] += 1
                users_by_segment[segment].add(uid)
            sid = real_id(r.get("subscribe_id"))
            if sid is None:
                without_ref += 1
            else:
                by_product[product_name(products, product_of.get(sid, ""), "unknown_subscription")] += 1
            created = parse_ts(r.get("created_at"))
            if created:
                span.add(created)
                latest.add(created)
                months[created.strftime("%Y-%m")] += 1

    return {
        "rows": total,
        "unique_accounts": len(all_users),
        "rows_by_event_month": dict(sorted(months.items())),
        "rows_by_subscription_product_from_id": dict(by_product.most_common()),
        "rows_with_subscription_reference": total - without_ref,
        "rows_without_subscription_reference": without_ref,
        "rows_by_account_trial_history": dict(rows_by_segment),
        "accounts_by_trial_history": {k: len(v) for k, v in users_by_segment.items()},
        **span.bounds(),
    }


def scan_operational_metrics(dump: Dump, latest: Span) -> dict:
    names: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    for r in dump.rows("metric_values"):
        names[r.get("metric_name", "") or "(empty)"] += 1
        statuses[r.get("status", "") or "(empty)"] += 1
        latest.add(parse_ts(r.get("created_at")))
    return {
        "rows": dump.row_counts["metric_values"],
        "metric_names": dict(names.most_common()),
        "status_counts": dict(statuses),
    }


def scan_device_code(dump: Dump, trial_accounts: set[str]) -> dict:
    accepted_by_device: dict[str, set[str]] = defaultdict(set)
    trials_by_device: dict[str, set[str]] = defaultdict(set)
    accepted: set[str] = set()

    for r in dump.rows("device_code"):
        device, uid = real_id(r.get("device_id")), real_id(r.get("accepted_by_user_id"))
        if device is None or uid is None:
            continue
        accepted.add(uid)
        accepted_by_device[device].add(uid)
        if uid in trial_accounts:
            trials_by_device[device].add(uid)

    shared = [g for g in accepted_by_device.values() if len(g) > 1]
    multi_trial = [g for g in trials_by_device.values() if len(g) > 1]
    return {
        "rows": dump.row_counts["device_code"],
        "devices_with_multiple_accepted_accounts": len(shared),
        "accounts_on_shared_devices": sum(map(len, shared)),
        "devices_with_multiple_trial_accounts": len(multi_trial),
        "trial_accounts_on_those_devices": sum(map(len, multi_trial)),
        "accepted_accounts": len(accepted),
    }


# --------------------------------------------------------------------------- main

def main() -> None:
    dump = Dump(DUMP)
    latest = Span()
    metrics: dict = {}

    def step(label: str, table: str) -> None:
        print(f"{label}: {dump.row_counts.get(table, 0):,} rows", flush=True)

    metrics["archive"] = {
        "path": "db",
        "bytes": dump.total_bytes,
        "schema_tables": len(dump.schemas),
        "data_csv_tables": len(dump.tables),
        "data_csv_names": dump.tables,
        "nested_log_archive_bytes": dump.size_of("logs.zip"),
    }
    catalog = scan_catalog(dump)
    products = catalog["products"]
    metrics["catalog"] = catalog

    trackers = {name: ShareTracker() for name in ("appmetrica_device_id", "appmetrica_profile_id", "ga4_client_id")}
    accounts, metrics["users"] = scan_users(dump, trackers, latest)
    trial_accounts = {uid for uid, acc in accounts.items() if acc.trial}
    step("users", "users")

    book = scan_orders(dump, products, latest)
    metrics["orders"] = book.report(dump.row_counts["orders"])
    step("orders", "orders")

    subs = scan_subscriptions(dump, products, latest)
    metrics["conversion"] = build_conversion(accounts, book, subs["first_basic"], subs["created"])
    metrics["subscriptions"] = subs["report"]
    metrics["transactions"] = scan_transactions(dump, book.status_by_id, latest)
    step("subscriptions", "subscribe")
    step("transactions", "transactions")

    metrics["devices_and_identity"] = scan_identity(dump, trackers, trial_accounts, latest)
    step("devices", "devices")

    metrics["sessions"] = scan_sessions(dump, latest)
    metrics["advertising"] = scan_ads(dump, subs["basic_holders"], latest)
    step("sessions", "sessions")
    step("ad views", "adv_view_history")

    metrics["connections"] = scan_connections(dump, products, subs["product_of"], accounts, latest)
    print(f"connections: {metrics['connections']['rows']:,} rows", flush=True)

    metrics["operational_metrics"] = scan_operational_metrics(dump, latest)
    metrics["device_code_reuse"] = scan_device_code(dump, trial_accounts)

    for table in dump.tables:
        if table not in dump.row_counts:
            for _ in dump.rows(table):
                pass
    metrics["row_counts"] = dict(sorted(dump.row_counts.items()))
    metrics["data_quality"] = {
        "malformed_row_widths_by_table": dict(dump.malformed),
        "tables_referenced_by_product_but_not_exported": [t for t in ("sub_limit",) if t not in dump.tables],
        "product_limit_ids": sorted({p["limit_id"] for p in products.values() if p.get("limit_id")}),
        "observation_max_event_time": fmt_ts(latest.hi),
    }

    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / "summary.json"
    target.write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"written {target}", flush=True)


if __name__ == "__main__":
    main()
