"""Published facts and per-session event history (Rule Language §2)."""

from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Iterable


EVENT_FIELDS = {
    "event.type": "string",
    "event.amount": "integer",
    "event.account_id": "string",
    "event.customer.id": "string",
    "event.customer.segment": "string",
    "event.customer.age_band": "string",
    "event.customer.account_age_days": "integer",
    "event.customer.last_active_days": "integer",
    "event.customer.avg_monthly_out": "integer",
    "event.customer.home_geo": "string",
    "event.geo": "string",
    "event.device_id": "string",
    "event.rail": "string",
    "event.memo": "string",
    "event.counterparty.account_id": "string",
    "event.counterparty.bank": "string",
    "event.counterparty.name": "string",
    "event.counterparty.first_seen": "string",
    "event.agent_id": "string",
    "event.card_id": "string",
    "event.merchant.id": "string",
    "event.merchant.category": "string",
    "event.merchant.country": "string",
    "event.entry_mode": "string",
    "event.biller_category": "string",
    "event.source": "string",
    "event.source_country": "string",
    "event.success": "boolean",
    "event.old_device_id": "string",
    "event.new_device_id": "string",
    "event.method": "string",
    "event.beneficiary.account_id": "string",
    "event.beneficiary.bank": "string",
    "event.beneficiary.name": "string",
    "event.ref_seq": "integer",
    "event.verdict": "string",
}

BUILTINS = {
    "account.balance": "integer",
    "txn.hour": "integer",
    "txn.geo_is_home": "boolean",
    "txn.amount_pct_of_monthly_avg": "integer",
    "counterparty.is_new": "boolean",
    "counterparty.first_seen_days": "integer",
    "counterparty.confirmed_fraud": "boolean",
    "counterparty.mins_since_beneficiary_add": "integer",
}

OUTGOING = frozenset(("TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"))
INCOMING = frozenset(("SALARY_CREDIT", "REMITTANCE_IN"))
TRANSFER = frozenset(("TRANSFER",))
CASHOUT = frozenset(("MFS_CASHOUT",))
CARD = frozenset(("CARD_TXN",))
LOGIN = frozenset(("LOGIN",))
DEVICE = frozenset(("DEVICE_CHANGE",))
RESET = frozenset(("PASSWORD_RESET",))
CUSTOMER = "customer.id"
ACCOUNT = "account_id"
PAYEE = "counterparty.account_id"


@dataclass(frozen=True, slots=True)
class Feature:
    key: str
    event_types: frozenset[str]
    aggregate: str
    minutes: int | None = None
    value: str = ""
    predicate: str = ""
    include_current: bool = False


FEATURES = {
    "f.agents_90m": Feature(ACCOUNT, CASHOUT, "distinct", 90, "agent_id", include_current=True),
    "f.bills_20m": Feature(ACCOUNT, frozenset(("BILL_PAY",)), "count", 20),
    "f.card_30m": Feature("card_id", CARD, "count", 30),
    "f.card_cnt_5m": Feature("card_id", CARD, "count", 5),
    "f.card_count_10m": Feature("card_id", CARD, "count", 10),
    "f.card_max_120m": Feature("card_id", CARD, "max", 120, "amount", include_current=True),
    "f.card_max_30m": Feature("card_id", CARD, "max", 30, "amount"),
    "f.card_txn_15m": Feature("card_id", CARD, "count", 15),
    "f.cash_count_60m": Feature(CUSTOMER, CASHOUT, "count", 60),
    "f.cash_max_45m": Feature(ACCOUNT, CASHOUT, "max", 45, "amount"),
    "f.cashouts_10m": Feature(ACCOUNT, CASHOUT, "count", 10),
    "f.cp_senders_30m": Feature(PAYEE, TRANSFER, "distinct", 30, ACCOUNT, include_current=True),
    "f.cust_amt_60m": Feature(CUSTOMER, TRANSFER | LOGIN, "sum", 60, "amount"),
    "f.dev_big_60m": Feature("device_id", TRANSFER | CASHOUT, "count", 60, predicate="big"),
    "f.dev_fail_30m": Feature("device_id", LOGIN, "count", 30, predicate="failed"),
    "f.dev_people_60m": Feature("device_id", LOGIN | TRANSFER, "distinct", 60, CUSTOMER),
    "f.devices_60m": Feature(CUSTOMER, LOGIN, "distinct", 60, "device_id"),
    "f.failed_25m": Feature(CUSTOMER, LOGIN, "count", 25, predicate="failed"),
    **{f"f.failed_logins_{n}m": Feature(CUSTOMER, LOGIN, "count", n, predicate="failed")
       for n in (20, 30, 45, 60)},
    "f.last_memo": Feature(ACCOUNT, TRANSFER, "last", value="memo"),
    "f.last_out_memo": Feature(ACCOUNT, TRANSFER | CASHOUT, "last", value="memo"),
    "f.last_reset_method": Feature(CUSTOMER, RESET, "last", value="method"),
    "f.mins_since_device_change": Feature(CUSTOMER, DEVICE, "since"),
    "f.mins_since_fail": Feature(CUSTOMER, LOGIN, "since", predicate="failed"),
    "f.mins_since_login": Feature(CUSTOMER, LOGIN, "since", predicate="successful"),
    "f.mins_since_out": Feature(ACCOUNT, OUTGOING, "since"),
    "f.mins_since_reset": Feature(CUSTOMER, RESET, "since"),
    "f.mins_since_sim_swap": Feature(CUSTOMER, frozenset(("SIM_SWAP",)), "since"),
    "f.new_device": Feature(CUSTOMER, DEVICE, "last", value="new_device_id"),
    "f.out_cnt_60m": Feature(ACCOUNT, OUTGOING, "count", 60),
    **{f"f.out_count_{n}m": Feature(ACCOUNT, OUTGOING, "count", n)
       for n in (10, 15, 20, 25, 30)},
    "f.out_new_sum_90m": Feature(ACCOUNT, TRANSFER, "sum", 90, "amount", predicate="new_payee"),
    "f.out_sum_30m_inc": Feature(ACCOUNT, OUTGOING, "sum", 30, "amount", include_current=True),
    **{f"f.out_sum_{n}m": Feature(ACCOUNT, OUTGOING, "sum", n, "amount")
       for n in (15, 30, 60, 90)},
    "f.payers_60m": Feature(PAYEE, TRANSFER, "distinct", 60, ACCOUNT),
    "f.senders_15m": Feature(PAYEE, TRANSFER, "distinct", 15, ACCOUNT, include_current=True),
    "f.senders_to_cp_60m": Feature(PAYEE, TRANSFER, "distinct", 60, ACCOUNT, include_current=True),
    "f.small_card_10m": Feature("card_id", CARD, "count", 10, predicate="small"),
    "f.tr_max_60m": Feature(ACCOUNT, TRANSFER, "max", 60, "amount"),
}

# A record lives in the indexes needed for its type, regardless of the current ruleset.
_INDEX_KEYS: dict[str, set[str]] = {}
for _feature in FEATURES.values():
    for _event_type in _feature.event_types:
        _INDEX_KEYS.setdefault(_event_type, set()).add(_feature.key)


def _value(event: dict, path: str):
    outer, _, inner = path.partition(".")
    value = event.get(outer)
    if inner:
        return value.get(inner) if isinstance(value, dict) else None
    return value


def _identity(value):
    # bool and int compare equal in Python, but distinct JSON types always differ.
    if type(value) in (str, int, float, bool):
        return (type(value), value)
    return None


def _seconds(timestamp: str) -> int:
    return int(datetime.fromisoformat(timestamp).timestamp())


def _qualifies(predicate: str, event: dict) -> bool:
    match predicate:
        case "":
            return True
        case "failed":
            return event.get("success") is False
        case "successful":
            return event.get("success") is True
        case "new_payee":
            return _value(event, "counterparty.first_seen") is None
        case "big":
            return type(event.get("amount")) is int and event["amount"] >= 10000
        case "small":
            return type(event.get("amount")) is int and event["amount"] <= 100
    raise ValueError(f"Invalid feature predicate {predicate}")


@dataclass(slots=True)
class Series:
    times: list[int] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)


class History:
    def __init__(self):
        self._series: dict[tuple, Series] = {}
        self._last_login: dict[tuple, int] = {}
        self._beneficiaries: dict[tuple, int] = {}

    def add(self, event: dict) -> None:
        """Called once after decision calculation, in committed sequence order."""
        kind = event["type"]
        stamp = _seconds(event["ts"])
        for key in _INDEX_KEYS.get(kind, ()):
            identity = _identity(_value(event, key))
            if identity is None:
                continue
            bucket = (kind, key, identity)
            series = self._series.get(bucket)
            if series is None:
                series = self._series[bucket] = Series()
            series.times.append(stamp)
            series.events.append(event)
        if kind == "LOGIN":
            customer = _identity(_value(event, CUSTOMER))
            if customer is not None and type(event.get("success")) is bool:
                self._last_login[customer, event["success"]] = stamp
        elif kind == "BENEFICIARY_ADD":
            customer = _identity(_value(event, CUSTOMER))
            beneficiary = _identity(_value(event, "beneficiary.account_id"))
            if customer is not None and beneficiary is not None:
                self._beneficiaries[customer, beneficiary] = stamp

    def resolve(self, name: str, event: dict, balance: int = 0, confirmed_fraud: Iterable = ()):
        if name in EVENT_FIELDS:
            return _value(event, name.removeprefix("event."))
        if name in FEATURES:
            return self._feature(FEATURES[name], event)
        if name not in BUILTINS or event.get("type") not in OUTGOING:
            return None
        if name == "account.balance":
            return balance
        if name == "txn.hour":
            return int(event["ts"][11:13])
        if name == "txn.geo_is_home":
            geo, home = event.get("geo"), _value(event, "customer.home_geo")
            return geo == home if type(geo) is str and type(home) is str else None
        if name == "txn.amount_pct_of_monthly_avg":
            amount, average = event.get("amount"), _value(event, "customer.avg_monthly_out")
            if type(amount) is int and type(average) is int:
                return amount * 100 // max(1, average)
            return None
        if event["type"] != "TRANSFER":
            return None
        payee = _value(event, PAYEE)
        if name == "counterparty.confirmed_fraud":
            return payee in confirmed_fraud if type(payee) is str else None
        if name == "counterparty.mins_since_beneficiary_add":
            pair = (_identity(_value(event, CUSTOMER)), _identity(payee))
            last = self._beneficiaries.get(pair)
            return (_seconds(event["ts"]) - last) // 60 if last is not None else None
        cp = event.get("counterparty")
        if not isinstance(cp, dict) or "first_seen" not in cp:
            return None
        first_seen = cp["first_seen"]
        if name == "counterparty.is_new":
            return first_seen is None
        if first_seen is None:
            return None
        return (date.fromisoformat(event["ts"][:10]) - date.fromisoformat(first_seen)).days

    def _feature(self, feature: Feature, event: dict):
        identity = _identity(_value(event, feature.key))
        if identity is None:
            return None
        now = _seconds(event["ts"])
        if feature.aggregate == "since" and feature.predicate:
            last = self._last_login.get((identity, feature.predicate == "successful"))
            return (now - last) // 60 if last is not None else None

        series = [self._series[bucket] for kind in feature.event_types
                  if (bucket := (kind, feature.key, identity)) in self._series]
        if feature.minutes is None:
            if not series:
                return None
            latest = max(series, key=lambda stream: stream.times[-1])
            if feature.aggregate == "since":
                return (now - latest.times[-1]) // 60
            return _value(latest.events[-1], feature.value)

        left = now - 60 * feature.minutes
        ranges = [(stream, bisect_left(stream.times, left), bisect_right(stream.times, now))
                  for stream in series]
        include = feature.include_current and event["type"] in feature.event_types
        if feature.aggregate == "count" and not feature.predicate:
            return sum(end - start for _, start, end in ranges) + int(include)

        def eligible():
            for stream, start, end in ranges:
                for index in range(start, end):
                    past = stream.events[index]
                    if _qualifies(feature.predicate, past):
                        yield past
            if include and _qualifies(feature.predicate, event):
                yield event

        if feature.aggregate == "count":
            return sum(1 for _ in eligible())
        values = (_value(record, feature.value) for record in eligible())
        if feature.aggregate == "distinct":
            return len({key for v in values if (key := _identity(v)) is not None})
        numbers = (v for v in values if type(v) is int)
        if feature.aggregate == "sum":
            return sum(numbers)
        return max(numbers, default=None)
