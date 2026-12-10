"""Small, independent specifications for test data, history scans, and scalar comparisons."""

import json
import unicodedata
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone


START = datetime(2026, 12, 11, 0, 0, 17, tzinfo=timezone(timedelta(hours=6)))
OUT = ("TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY")
IN = ("SALARY_CREDIT", "REMITTANCE_IN")
BIG = 2**55 + 181
ACK = {"decision": "ACK", "actions": [], "matched_rules": [], "reason_codes": ["NONE"]}


def stamp(offset):
    return (START + timedelta(seconds=offset)).isoformat()


def event(kind, offset, who=0, seq=1):
    key = str(who)
    base = {"session_id": "independent-oracle", "seq": seq, "type": kind, "ts": stamp(offset),
            "received_at": stamp(offset + seq % 11)}
    customer = {"id": "C-" + key, "home_geo": "বগুড়া", "segment": "BUSINESS",
                "age_band": "36-45", "account_age_days": 237, "avg_monthly_out": 313,
                "last_active_days": 17}
    if kind in ("RULES_UPDATE", "SESSION_START", "SESSION_END"):
        return base
    if kind == "ANALYST_VERDICT":
        return {**base, "ref_seq": 113, "verdict": "FRAUD"}
    base["customer"] = customer
    if kind in OUT + IN:
        base.update(account_id="A-" + key, amount=BIG)
    if kind in ("LOGIN", "PASSWORD_RESET", "TRANSFER"):
        base["device_id"] = "device-" + key
    if kind in ("LOGIN", "MFS_CASHOUT", "TRANSFER"):
        base["geo"] = customer["home_geo"]
    specifics = {
        "TRANSFER": {"counterparty": {"account_id": "X-" + key, "bank": "Other and Co", "name": "কে ",
                                      "first_seen": "2026-12-09"}, "rail": "RTGS", "memo": " নোট  "},
        "CARD_TXN": {"merchant": {"id": "M-39", "category": "Other", "country": "BD"},
                     "card_id": "card-" + key, "entry_mode": "POS"},
        "BILL_PAY": {"biller_category": " পানি "},
        "MFS_CASHOUT": {"agent_id": "agent-" + key, "memo": "MFS"},
        "LOGIN": {"success": False},
        "PASSWORD_RESET": {"method": "free text"},
        "DEVICE_CHANGE": {"old_device_id": "old-" + key, "new_device_id": "new-" + key},
        "BENEFICIARY_ADD": {"beneficiary": {"account_id": "X-" + key, "bank": "AddBank", "name": "saved"}},
        "SALARY_CREDIT": {"source": "Wage source"},
        "REMITTANCE_IN": {"source_country": "AE"},
        "SIM_SWAP": {},
    }
    base.update(specifics[kind])
    return base


def path(record, name):
    value = record
    for part in name.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def assign(record, name, value):
    parts = name.split(".")
    for part in parts[:-1]:
        record = record.setdefault(part, {})
    record[parts[-1]] = value


def exact(value, expected):
    # JSON text comparison catches Python's bool == int equality and keeps precise big integers.
    assert json.dumps(value, sort_keys=True, ensure_ascii=False) == json.dumps(expected, sort_keys=True, ensure_ascii=False)


@dataclass(frozen=True)
class Measure:
    key: str
    types: tuple
    operation: str
    minutes: int | None = None
    field: str = ""
    condition: str = ""
    include_current: bool = False


MEASURES = {}


def register(name, key, types, operation="count", minutes=None, field="", condition="", include=False):
    MEASURES["f." + name] = Measure(key, tuple(types.split()), operation, minutes, field, condition, include)


# Transcribed independently from Rule Language pp. 11–15. Group keys include the
# current event's value even when its type differs from the counted source types.
register("agents_90m", "account_id", "MFS_CASHOUT", "distinct", 90, "agent_id", include=True)
register("bills_20m", "account_id", "BILL_PAY", minutes=20)
for name, w in (("card_30m", 30), ("card_cnt_5m", 5), ("card_count_10m", 10), ("card_txn_15m", 15)):
    register(name, "card_id", "CARD_TXN", minutes=w)
register("card_max_120m", "card_id", "CARD_TXN", "max", 120, "amount", include=True)
register("card_max_30m", "card_id", "CARD_TXN", "max", 30, "amount")
register("cash_count_60m", "customer.id", "MFS_CASHOUT", minutes=60)
register("cash_max_45m", "account_id", "MFS_CASHOUT", "max", 45, "amount")
register("cashouts_10m", "account_id", "MFS_CASHOUT", minutes=10)
register("cp_senders_30m", "counterparty.account_id", "TRANSFER", "distinct", 30, "account_id", include=True)
register("cust_amt_60m", "customer.id", "TRANSFER LOGIN", "sum", 60, "amount")
register("dev_big_60m", "device_id", "TRANSFER MFS_CASHOUT", minutes=60, condition="big")
register("dev_fail_30m", "device_id", "LOGIN", minutes=30, condition="failed")
register("dev_people_60m", "device_id", "LOGIN TRANSFER", "distinct", 60, "customer.id")
register("devices_60m", "customer.id", "LOGIN", "distinct", 60, "device_id")
for name, w in (("failed_25m", 25), *((f"failed_logins_{w}m", w) for w in (20, 30, 45, 60))):
    register(name, "customer.id", "LOGIN", minutes=w, condition="failed")
register("last_memo", "account_id", "TRANSFER", "latest", field="memo")
register("last_out_memo", "account_id", "TRANSFER MFS_CASHOUT", "latest", field="memo")
register("last_reset_method", "customer.id", "PASSWORD_RESET", "latest", field="method")
register("mins_since_device_change", "customer.id", "DEVICE_CHANGE", "since")
register("mins_since_fail", "customer.id", "LOGIN", "since", condition="failed")
register("mins_since_login", "customer.id", "LOGIN", "since", condition="succeeded")
register("mins_since_out", "account_id", " ".join(OUT), "since")
register("mins_since_reset", "customer.id", "PASSWORD_RESET", "since")
register("mins_since_sim_swap", "customer.id", "SIM_SWAP", "since")
register("new_device", "customer.id", "DEVICE_CHANGE", "latest", field="new_device_id")
for w in (10, 15, 20, 25, 30, 60):
    register(f"out_count_{w}m" if w != 60 else "out_cnt_60m", "account_id", " ".join(OUT), minutes=w)
for w in (15, 30, 60, 90):
    register(f"out_sum_{w}m", "account_id", " ".join(OUT), "sum", w, "amount")
register("out_new_sum_90m", "account_id", "TRANSFER", "sum", 90, "amount", "new_payee")
register("out_sum_30m_inc", "account_id", " ".join(OUT), "sum", 30, "amount", include=True)
register("payers_60m", "counterparty.account_id", "TRANSFER", "distinct", 60, "account_id")
register("senders_15m", "counterparty.account_id", "TRANSFER", "distinct", 15, "account_id", include=True)
register("senders_to_cp_60m", "counterparty.account_id", "TRANSFER", "distinct", 60, "account_id", include=True)
register("small_card_10m", "card_id", "CARD_TXN", minutes=10, condition="small")
register("tr_max_60m", "account_id", "TRANSFER", "max", 60, "amount")


def passes_filter(condition, record):
    if condition == "big":
        return record["amount"] >= 10000
    if condition == "small":
        return record["amount"] <= 100
    if condition == "failed":
        return record["success"] is False
    if condition == "succeeded":
        return record["success"] is True
    if condition == "new_payee":
        return path(record, "counterparty.first_seen") is None
    return True


def scan(name, previous, current):
    spec = MEASURES[name]
    group = path(current, spec.key)
    if group is None:
        return None
    now = datetime.fromisoformat(current["ts"])
    lower = (now - timedelta(minutes=spec.minutes)).isoformat() if spec.minutes is not None else ""
    records = [
        item for item in [*previous, *([current] if spec.include_current else [])]
        if item["type"] in spec.types and path(item, spec.key) == group
        and lower <= item["ts"] <= current["ts"] and passes_filter(spec.condition, item)
    ]
    if spec.operation == "count":
        return len(records)
    if spec.operation == "since":
        if not records:
            return None
        return int((now - datetime.fromisoformat(records[-1]["ts"])).total_seconds()) // 60
    if spec.operation == "latest":
        return path(records[-1], spec.field) if records else None
    values = [path(item, spec.field) for item in records if path(item, spec.field) is not None]
    if spec.operation == "sum":
        return sum(values)
    if spec.operation == "max":
        return max(values, default=None)
    assert spec.operation == "distinct"
    return len({(type(v), v) for v in values})


def reference_fact(name, previous, current, available, fraud):
    if name.startswith("event."):
        return path(current, name[6:])
    if name in MEASURES:
        return scan(name, previous, current)
    if current["type"] not in OUT:
        return None
    now = datetime.fromisoformat(current["ts"])
    if name == "account.balance":
        return available
    if name == "txn.hour":
        return now.hour
    if name == "txn.geo_is_home":
        return current["geo"] == current["customer"]["home_geo"] if "geo" in current else None
    if name == "txn.amount_pct_of_monthly_avg":
        return current["amount"] * 100 // max(1, current["customer"]["avg_monthly_out"])
    if current["type"] != "TRANSFER":
        return None
    cp = current["counterparty"]
    if name == "counterparty.is_new":
        return cp["first_seen"] is None
    if name == "counterparty.first_seen_days":
        return (now.date() - date.fromisoformat(cp["first_seen"])).days if cp["first_seen"] else None
    if name == "counterparty.confirmed_fraud":
        return cp["account_id"] in fraud
    if name == "counterparty.mins_since_beneficiary_add":
        for earlier in reversed(previous):
            if (earlier["type"] == "BENEFICIARY_ADD"
                and earlier["customer"]["id"] == current["customer"]["id"]
                and earlier["beneficiary"]["account_id"] == cp["account_id"]):
                return int((now-datetime.fromisoformat(earlier["ts"])).total_seconds()) // 60
    return None


def compare(actual, op, value):
    if op == "is_missing":
        return actual is None
    if actual is None:
        return False
    if op in ("eq", "neq"):
        return type(actual) is type(value) and ((actual == value) == (op == "eq"))
    if op in ("in", "not_in"):
        present = any(type(actual) is type(item) and actual == item for item in value)
        return present == (op == "in")
    if op == "contains_any":
        normalize = lambda item: unicodedata.normalize("NFC", item).lower()
        return isinstance(actual, str) and any(normalize(item) in normalize(actual) for item in value)
    if type(actual) is not int or type(value) is not int:
        return False
    return {"gt": actual > value, "gte": actual >= value, "lt": actual < value, "lte": actual <= value}[op]


def expected_condition(node, facts):
    if "all" in node:
        return all(expected_condition(x, facts) for x in node["all"])
    if "any" in node:
        return any(expected_condition(x, facts) for x in node["any"])
    if "not" in node:
        return not expected_condition(node["not"], facts)
    return compare(facts[node["fact"]], node["op"], node.get("value"))


def fact_names(node):
    if "fact" in node:
        yield node["fact"]
    else:
        for group, children in node.items():
            for child in ([children] if group == "not" else children):
                yield from fact_names(child)
