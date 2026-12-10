"""Strict wire-contract JSON parsing and schema validation (Problem Statement §§7–8)."""

from __future__ import annotations

from datetime import date
import json
import re
from typing import Any


class ApiError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


ALL_EVENT_TYPES = frozenset((
    "SESSION_START",
    "RULES_UPDATE",
    "SESSION_END",
    "LOGIN",
    "DEVICE_CHANGE",
    "SIM_SWAP",
    "PASSWORD_RESET",
    "BENEFICIARY_ADD",
    "TRANSFER",
    "MFS_CASHOUT",
    "CARD_TXN",
    "BILL_PAY",
    "SALARY_CREDIT",
    "REMITTANCE_IN",
    "ANALYST_VERDICT",
))

MONEY_OUT_TYPES = frozenset(("TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"))
MONEY_IN_TYPES = frozenset(("SALARY_CREDIT", "REMITTANCE_IN"))
MONEY_TYPES = MONEY_OUT_TYPES | MONEY_IN_TYPES

VALID_SEGMENTS = frozenset(("STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"))
VALID_AGE_BANDS = frozenset(("18-25", "26-35", "36-45", "46-59", "60+"))
VALID_RAILS = frozenset(("NPSB", "BEFTN", "RTGS", "INTERNAL"))
VALID_ENTRY_MODES = frozenset(("ONLINE", "POS"))
VALID_VERDICTS = frozenset(("FRAUD", "LEGIT"))
VALID_DECISIONS = frozenset(("APPROVE", "HOLD", "DECLINE"))
VALID_REASONS = frozenset((
    "ACCOUNT_TAKEOVER",
    "MULE_ACTIVITY",
    "SOCIAL_ENGINEERING_SCAM",
    "CARD_TESTING",
    "DORMANT_REACTIVATION",
    "NONE",
))

_TS_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\+06:00", re.ASCII)
_DATE_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})", re.ASCII)


def _reject_constant(val: str) -> Any:
    raise ApiError(400, "MALFORMED_JSON")


def parse_json_object(raw_bytes: bytes) -> dict[str, Any]:
    try:
        text = raw_bytes.decode("utf-8")
        obj = json.loads(text, parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ApiError(400, "MALFORMED_JSON") from exc
    if not isinstance(obj, dict):
        raise ApiError(400, "MALFORMED_JSON")
    return obj


def canonical_json(obj: dict[str, Any]) -> str:
    """Canonical duplicate identity excluding only top-level received_at."""
    payload = {k: v for k, v in obj.items() if k != "received_at"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def validate_duplicate_envelope(event: dict[str, Any]) -> None:
    """Verify a duplicate delivery still carries a valid top-level received_at >= ts."""
    ts = _validate_timestamp(_req(event, "ts"))
    received_at = _validate_timestamp(_req(event, "received_at"))
    if received_at < ts:
        raise ApiError(400, "INVALID_FIELD")


def _req(mapping: dict[str, Any], key: str) -> Any:
    if key not in mapping or mapping[key] is None:
        raise ApiError(400, "MISSING_FIELD")
    return mapping[key]


def _req_str(mapping: dict[str, Any], key: str) -> str:
    val = _req(mapping, key)
    if type(val) is not str:
        raise ApiError(400, "INVALID_FIELD")
    return val


def _req_int(mapping: dict[str, Any], key: str, *, min_value: int | None = None) -> int:
    val = _req(mapping, key)
    if type(val) is not int:
        raise ApiError(400, "INVALID_FIELD")
    if min_value is not None and val < min_value:
        raise ApiError(400, "INVALID_FIELD")
    return val


def _req_bool(mapping: dict[str, Any], key: str) -> bool:
    val = _req(mapping, key)
    if type(val) is not bool:
        raise ApiError(400, "INVALID_FIELD")
    return val


def _req_dict(mapping: dict[str, Any], key: str) -> dict[str, Any]:
    val = _req(mapping, key)
    if not isinstance(val, dict):
        raise ApiError(400, "INVALID_FIELD")
    return val


def _req_enum(mapping: dict[str, Any], key: str, allowed: frozenset[str]) -> str:
    val = _req_str(mapping, key)
    if val not in allowed:
        raise ApiError(400, "INVALID_FIELD")
    return val


def _validate_timestamp(val: Any) -> str:
    if type(val) is not str:
        raise ApiError(400, "INVALID_FIELD")
    m = _TS_RE.fullmatch(val)
    if not m:
        raise ApiError(400, "INVALID_FIELD")
    year, month, day, hour, minute, second = (int(g) for g in m.groups())
    try:
        date(year, month, day)
    except ValueError as exc:
        raise ApiError(400, "INVALID_FIELD") from exc
    if not (0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        raise ApiError(400, "INVALID_FIELD")
    return val


def _validate_date(val: Any) -> str:
    if type(val) is not str:
        raise ApiError(400, "INVALID_FIELD")
    m = _DATE_RE.fullmatch(val)
    if not m:
        raise ApiError(400, "INVALID_FIELD")
    year, month, day = (int(g) for g in m.groups())
    try:
        date(year, month, day)
    except ValueError as exc:
        raise ApiError(400, "INVALID_FIELD") from exc
    return val


def validate_routing_identity(event: dict[str, Any]) -> tuple[str, int]:
    """Validate session_id and seq before checking owned/stale sequences."""
    session_id = _req_str(event, "session_id")
    seq = _req_int(event, "seq", min_value=1)
    return session_id, seq


def _validate_customer(event: dict[str, Any]) -> None:
    cust = _req_dict(event, "customer")
    _req_str(cust, "id")
    _req_enum(cust, "segment", VALID_SEGMENTS)
    _req_enum(cust, "age_band", VALID_AGE_BANDS)
    _req_int(cust, "account_age_days", min_value=0)
    _req_int(cust, "last_active_days", min_value=0)
    _req_int(cust, "avg_monthly_out", min_value=0)
    _req_str(cust, "home_geo")


def _validate_optional_memo(event: dict[str, Any]) -> None:
    if "memo" in event and event["memo"] is not None:
        if type(event["memo"]) is not str:
            raise ApiError(400, "INVALID_FIELD")


def _validate_ruleset_structure(rules_obj: dict[str, Any]) -> None:
    _req_str(rules_obj, "version")
    default = _req_dict(rules_obj, "default")
    _req_enum(default, "decision", VALID_DECISIONS)
    _req_enum(default, "reason", VALID_REASONS)
    rules_list = _req(rules_obj, "rules")
    if not isinstance(rules_list, list):
        raise ApiError(400, "INVALID_FIELD")
    seen_ids: set[str] = set()
    for item in rules_list:
        if not isinstance(item, dict):
            raise ApiError(400, "INVALID_FIELD")
        rid = _req_str(item, "id")
        if rid in seen_ids:
            raise ApiError(400, "INVALID_FIELD")
        seen_ids.add(rid)
        _req_int(item, "priority")
        _req_bool(item, "enabled")
        _req_str(item, "text")


def _validate_config(event: dict[str, Any]) -> None:
    cfg = _req_dict(event, "config")
    night_start = _validate_timestamp(_req(cfg, "night_start"))
    night_end = _validate_timestamp(_req(cfg, "night_end"))
    if night_end < night_start:
        raise ApiError(400, "INVALID_FIELD")
    _req_int(cfg, "hold_capacity_per_hour", min_value=0)
    _req_int(cfg, "gap_timeout_ms", min_value=0)
    accounts = _req(cfg, "accounts")
    if not isinstance(accounts, list):
        raise ApiError(400, "INVALID_FIELD")
    for acc in accounts:
        if not isinstance(acc, dict):
            raise ApiError(400, "INVALID_FIELD")
        _req_str(acc, "account_id")
        _req_str(acc, "customer_id")
        _req_int(acc, "balance", min_value=0)
    rules_obj = _req_dict(cfg, "rules")
    _validate_ruleset_structure(rules_obj)


def validate_event_schema(event: dict[str, Any]) -> str:
    """Validate envelope timestamps, event type, and type-specific required fields."""
    raw_type = _req(event, "type")
    if type(raw_type) is not str:
        raise ApiError(400, "INVALID_FIELD")

    ts = _validate_timestamp(_req(event, "ts"))
    received_at = _validate_timestamp(_req(event, "received_at"))
    if received_at < ts:
        raise ApiError(400, "INVALID_FIELD")

    if raw_type not in ALL_EVENT_TYPES:
        raise ApiError(400, "UNKNOWN_TYPE")

    match raw_type:
        case "SESSION_START":
            _validate_config(event)
        case "RULES_UPDATE":
            rules_obj = _req_dict(event, "rules")
            _validate_ruleset_structure(rules_obj)
        case "SESSION_END":
            pass
        case "LOGIN":
            _validate_customer(event)
            _req_str(event, "device_id")
            _req_str(event, "geo")
            _req_bool(event, "success")
        case "DEVICE_CHANGE":
            _validate_customer(event)
            _req_str(event, "old_device_id")
            _req_str(event, "new_device_id")
        case "SIM_SWAP":
            _validate_customer(event)
        case "PASSWORD_RESET":
            _validate_customer(event)
            _req_str(event, "device_id")
            _req_str(event, "method")
        case "BENEFICIARY_ADD":
            _validate_customer(event)
            ben = _req_dict(event, "beneficiary")
            _req_str(ben, "account_id")
            _req_str(ben, "bank")
            _req_str(ben, "name")
        case "TRANSFER":
            _validate_customer(event)
            _req_str(event, "account_id")
            _req_int(event, "amount", min_value=1)
            _req_enum(event, "rail", VALID_RAILS)
            _req_str(event, "device_id")
            _req_str(event, "geo")
            cp = _req_dict(event, "counterparty")
            _req_str(cp, "account_id")
            _req_str(cp, "bank")
            _req_str(cp, "name")
            if "first_seen" not in cp:
                raise ApiError(400, "MISSING_FIELD")
            if cp["first_seen"] is not None:
                _validate_date(cp["first_seen"])
            _validate_optional_memo(event)
        case "MFS_CASHOUT":
            _validate_customer(event)
            _req_str(event, "account_id")
            _req_int(event, "amount", min_value=1)
            _req_str(event, "agent_id")
            _req_str(event, "geo")
            _validate_optional_memo(event)
        case "CARD_TXN":
            _validate_customer(event)
            _req_str(event, "account_id")
            _req_int(event, "amount", min_value=1)
            _req_str(event, "card_id")
            merch = _req_dict(event, "merchant")
            _req_str(merch, "id")
            _req_str(merch, "category")
            _req_str(merch, "country")
            _req_enum(event, "entry_mode", VALID_ENTRY_MODES)
        case "BILL_PAY":
            _validate_customer(event)
            _req_str(event, "account_id")
            _req_int(event, "amount", min_value=1)
            _req_str(event, "biller_category")
        case "SALARY_CREDIT":
            _validate_customer(event)
            _req_str(event, "account_id")
            _req_int(event, "amount", min_value=1)
            _req_str(event, "source")
        case "REMITTANCE_IN":
            _validate_customer(event)
            _req_str(event, "account_id")
            _req_int(event, "amount", min_value=1)
            _req_str(event, "source_country")
        case "ANALYST_VERDICT":
            _req_int(event, "ref_seq", min_value=1)
            _req_enum(event, "verdict", VALID_VERDICTS)

    return raw_type


def validate_session_accounts(event: dict[str, Any], kind: str, account_ids: frozenset[str]) -> None:
    if kind in MONEY_TYPES:
        if event["account_id"] not in account_ids:
            raise ApiError(400, "UNKNOWN_ACCOUNT")
        if kind == "TRANSFER" and event["rail"] == "INTERNAL":
            if event["counterparty"]["account_id"] not in account_ids:
                raise ApiError(400, "UNKNOWN_ACCOUNT")
