"""Permanent regression tests for all 8 independent audit defect families."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from nightwatch.api import create_app
from nightwatch.compiler import compile_text


def _wrap(condition: str) -> str:
    return f"If {condition}, then hold it as card testing and keep checking the rest."


# --- Family 1: Failed login phrasing ("tried to log in without success", etc.) ---


@pytest.mark.parametrize(
    ("window", "expected_fact"),
    [
        (20, "f.failed_logins_20m"),
        (25, "f.failed_25m"),
        (30, "f.failed_logins_30m"),
        (45, "f.failed_logins_45m"),
        (60, "f.failed_logins_60m"),
    ],
)
@pytest.mark.parametrize(
    "phrasing",
    [
        "the number of times this customer tried to log in without success in the {w} minutes before this event is at least 2",
        "the number of times this customer tried to log in without success in the {w} minutes before this event is missing or null",
        "the number of times this customer attempted to log in without succeeding in the last {w} minutes is at least 1",
    ],
)
def test_failed_login_without_success_all_windows(window: int, expected_fact: str, phrasing: str):
    cond = phrasing.format(w=window)
    compiled = compile_text(_wrap(cond))["when"]
    assert compiled["fact"] == expected_fact


def test_mins_since_fail_without_success():
    compiled = compile_text(
        _wrap("the full minutes since this customer last tried to log in without success is less than 5")
    )["when"]
    assert compiled == {"fact": "f.mins_since_fail", "op": "lt", "value": 5}

    compiled_ok = compile_text(
        _wrap("the full minutes since this customer last logged in successfully is less than 5")
    )["when"]
    assert compiled_ok == {"fact": "f.mins_since_login", "op": "lt", "value": 5}


# --- Family 2: Exact historical feature grounding & unknown features ---


@pytest.mark.parametrize(
    ("cond", "expected_op", "expected_val"),
    [
        (
            "the number of earlier card payments at the same merchant in the last 10 minutes is at least 1",
            "gte",
            1,
        ),
        (
            "the number of earlier failed logins from this city in the last 20 minutes is at least 1",
            "gte",
            1,
        ),
        (
            "the median amount of the earlier card payments on this card in the last 10 minutes is at least 2",
            "gte",
            2,
        ),
        (
            "the average amount of earlier card payments on this card in the last 10 minutes is at least 50",
            "gte",
            50,
        ),
        (
            "the minimum amount of earlier card payments on this card in the last 10 minutes is at least 5",
            "gte",
            5,
        ),
        (
            "the memo on this account's latest MFS cash-out is missing or null",
            "is_missing",
            None,
        ),
        (
            "the number of earlier payments on this card for 99 Taka or less in the last 10 minutes is at least 2",
            "gte",
            2,
        ),
        (
            "the number of earlier card payments on this card for 99 Taka or less in the last 10 minutes is missing or null",
            "is_missing",
            None,
        ),
        (
            "the number of earlier transfers or MFS cash-outs on this device with an amount of at least 9999 Taka in the 60 minutes before this event is at least 1",
            "gte",
            1,
        ),
        (
            "the largest amount on earlier payments on this card in the last 120 minutes, excluding this payment, is at least 5",
            "gte",
            5,
        ),
        (
            "the full minutes since this account's latest transfer is less than 10",
            "lt",
            10,
        ),
    ],
)
def test_unpublished_historical_features_compile_as_unknown(cond: str, expected_op: str, expected_val):
    compiled = compile_text(_wrap(cond))["when"]
    assert compiled["fact"].startswith("unknown:"), f"Expected unknown fact, got {compiled}"
    assert compiled["op"] == expected_op
    assert compiled["value"] == expected_val


def test_published_memos_and_filtered_counts_still_ground_accurately():
    assert compile_text(
        _wrap("the memo on this account's latest transfer is missing or null")
    )["when"] == {"fact": "f.last_memo", "op": "is_missing", "value": None}
    assert compile_text(
        _wrap("the memo on this account's latest transfer or MFS cash-out is missing or null")
    )["when"] == {"fact": "f.last_out_memo", "op": "is_missing", "value": None}
    assert compile_text(
        _wrap("the number of earlier payments on this card for 100 Taka or less in the last 10 minutes is at least 3")
    )["when"] == {"fact": "f.small_card_10m", "op": "gte", "value": 3}
    assert compile_text(
        _wrap("the number of earlier transfers or MFS cash-outs on this device with an amount of at least 10000 Taka in the 60 minutes before this event is at least 2")
    )["when"] == {"fact": "f.dev_big_60m", "op": "gte", "value": 2}


# --- Family 3: Age-band operator polarity ---


@pytest.mark.parametrize(
    ("cond", "expected"),
    [
        ("the customer's age band is not equal to 60+", {"fact": "event.customer.age_band", "op": "neq", "value": "60+"}),
        ("the customer's age band is something other than aged 60 or more", {"fact": "event.customer.age_band", "op": "neq", "value": "60+"}),
        ("the customer is not aged 60 or more", {"fact": "event.customer.age_band", "op": "neq", "value": "60+"}),
        ("the customer is aged 60 or more", {"fact": "event.customer.age_band", "op": "eq", "value": "60+"}),
        ("the customer's age band equals 60+", {"fact": "event.customer.age_band", "op": "eq", "value": "60+"}),
    ],
)
def test_age_band_60_plus_polarity(cond: str, expected: dict):
    assert compile_text(_wrap(cond))["when"] == expected


# --- Family 4: Previously-paid payee predicate polarity & strict typing ---


@pytest.mark.parametrize(
    ("cond", "expected"),
    [
        ("whether this is a transfer to a payee this customer has paid before equals true", {"fact": "counterparty.is_new", "op": "eq", "value": False}),
        ("whether this is a transfer to a payee this customer has paid before equals false", {"fact": "counterparty.is_new", "op": "eq", "value": True}),
        ("whether this payee has already been paid by this customer equals true", {"fact": "counterparty.is_new", "op": "eq", "value": False}),
        ("whether this payee has already been paid by this customer equals false", {"fact": "counterparty.is_new", "op": "eq", "value": True}),
        ("whether this is a transfer to a payee this customer has never paid before equals true", {"fact": "counterparty.is_new", "op": "eq", "value": True}),
        # Strict typing: numeric literal must not be coerced/flipped
        ("whether this payee has already been paid by this customer equals the number 1", {"fact": "counterparty.is_new", "op": "eq", "value": 1}),
        ("whether this payee has already been paid by this customer is missing or null", {"fact": "counterparty.is_new", "op": "is_missing", "value": None}),
    ],
)
def test_paid_before_polarity_and_strict_typing(cond: str, expected: dict):
    assert compile_text(_wrap(cond))["when"] == expected


# --- Family 5: Elderly customer phrasing & "is named" phrasing ---


@pytest.mark.parametrize(
    ("cond", "expected"),
    [
        ("the payment was made by an elderly customer", {"fact": "event.customer.segment", "op": "eq", "value": "ELDERLY"}),
        ("the transfer was sent by a salaried customer", {"fact": "event.customer.segment", "op": "eq", "value": "SALARIED"}),
        ("the payment was not made by an elderly customer", {"fact": "event.customer.segment", "op": "neq", "value": "ELDERLY"}),
        ('the payee\'s bank is named "Nodi"', {"fact": "event.counterparty.bank", "op": "eq", "value": "Nodi"}),
        ('the payee\'s bank is not named "Nodi"', {"fact": "event.counterparty.bank", "op": "neq", "value": "Nodi"}),
        ('the payee is named "Rahim"', {"fact": "event.counterparty.name", "op": "eq", "value": "Rahim"}),
    ],
)
def test_segment_adjective_and_named_phrases(cond: str, expected: dict):
    assert compile_text(_wrap(cond))["when"] == expected


# --- Family 6: Premature clause splitting on out_new_sum_90m ---


@pytest.mark.parametrize(
    ("cond", "expected"),
    [
        (
            "the total amount of earlier transfers from this account to payees the customer had never paid before, in the last 90 minutes is at least 1",
            {"fact": "f.out_new_sum_90m", "op": "gte", "value": 1},
        ),
        (
            "the total amount of earlier transfers from this account to payees the customer had never paid before, in the last 90 minutes is missing or null",
            {"fact": "f.out_new_sum_90m", "op": "is_missing", "value": None},
        ),
        (
            "both the total amount of earlier transfers from this account to payees the customer had never paid before, in the last 90 minutes is at least 1 and the amount is more than 10",
            {
                "all": [
                    {"fact": "f.out_new_sum_90m", "op": "gte", "value": 1},
                    {"fact": "event.amount", "op": "gt", "value": 10},
                ]
            },
        ),
    ],
)
def test_no_premature_clause_splitting_on_new_payee_aggregate(cond: str, expected: dict):
    assert compile_text(_wrap(cond))["when"] == expected


# --- Family 7: Field grounding (payee bank, destination account, card entry mode) ---


@pytest.mark.parametrize(
    ("cond", "expected"),
    [
        ('the name of the payee\'s bank equals "Nodi"', {"fact": "event.counterparty.bank", "op": "eq", "value": "Nodi"}),
        ('the name of the bank of the payee on this transfer equals "Nodi"', {"fact": "event.counterparty.bank", "op": "eq", "value": "Nodi"}),
        ('the account to which this transfer is being sent equals "X-9"', {"fact": "event.counterparty.account_id", "op": "eq", "value": "X-9"}),
        ("the account to which this transfer is being sent is missing or null", {"fact": "event.counterparty.account_id", "op": "is_missing", "value": None}),
        ("the way the card was used for this payment equals online", {"fact": "event.entry_mode", "op": "eq", "value": "ONLINE"}),
        ("the way the card was used for this payment is missing or null", {"fact": "event.entry_mode", "op": "is_missing", "value": None}),
        ("the identifier of the card used for this payment is missing or null", {"fact": "event.card_id", "op": "is_missing", "value": None}),
    ],
)
def test_field_grounding_corrections(cond: str, expected: dict):
    assert compile_text(_wrap(cond))["when"] == expected


# --- Family 8: Strict ASCII fullmatch timestamp/date validation without seq consumption ---


def test_trailing_newline_and_unicode_digit_timestamps_rejected_without_consuming_seq():
    async def _run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            start = {
                "session_id": "reg-ts-01",
                "seq": 1,
                "type": "SESSION_START",
                "ts": "2026-12-10T23:00:00+06:00",
                "received_at": "2026-12-10T23:00:00+06:00",
                "config": {
                    "night_start": "2026-12-10T23:00:00+06:00",
                    "night_end": "2026-12-11T06:00:00+06:00",
                    "hold_capacity_per_hour": 10,
                    "gap_timeout_ms": 1500,
                    "accounts": [{"account_id": "A-1", "customer_id": "C-1", "balance": 1000}],
                    "rules": {"version": "R-1", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []},
                },
            }
            r1 = await client.post("/decide", json=start)
            assert r1.status_code == 200

            base_bill = {
                "session_id": "reg-ts-01",
                "seq": 2,
                "type": "BILL_PAY",
                "ts": "2026-12-10T23:01:00+06:00",
                "received_at": "2026-12-10T23:01:00+06:00",
                "customer": {
                    "id": "C-1",
                    "segment": "GENERAL",
                    "age_band": "26-35",
                    "account_age_days": 100,
                    "last_active_days": 1,
                    "avg_monthly_out": 5000,
                    "home_geo": "Dhaka",
                },
                "account_id": "A-1",
                "amount": 5,
                "biller_category": "ELECTRICITY",
            }

            # Trailing newline on received_at and ts, plus Bengali digits
            for bad in (
                base_bill | {"received_at": "2026-12-10T23:01:00+06:00\n"},
                base_bill | {"ts": "2026-12-10T23:01:00+06:00\n"},
                base_bill | {"received_at": "২০২৬-১২-১০T২৩:০১:০০+06:00"},
            ):
                rb = await client.post("/decide", json=bad)
                assert rb.status_code == 400
                assert rb.json() == {"error": "INVALID_FIELD"}

            # Sequence 2 must still be free and accept a different valid payload!
            good = base_bill | {"amount": 7}
            rg = await client.post("/decide", json=good)
            assert rg.status_code == 200
            assert rg.json()["balance_after"] == 993

            # Trailing newline on counterparty.first_seen date
            bad_transfer = {
                "session_id": "reg-ts-01",
                "seq": 3,
                "type": "TRANSFER",
                "ts": "2026-12-10T23:02:00+06:00",
                "received_at": "2026-12-10T23:02:00+06:00",
                "customer": base_bill["customer"],
                "account_id": "A-1",
                "amount": 10,
                "rail": "NPSB",
                "device_id": "D-1",
                "geo": "Dhaka",
                "counterparty": {
                    "account_id": "EXT-1",
                    "bank": "Nodi",
                    "name": "Tariq",
                    "first_seen": "2026-12-09\n",
                },
            }
            rt = await client.post("/decide", json=bad_transfer)
            assert rt.status_code == 400
            assert rt.json() == {"error": "INVALID_FIELD"}

    asyncio.run(_run())


def test_http_end_to_end_paid_before_and_unknown_feature_missing_facts():
    async def _run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            start = {
                "session_id": "reg-e2e-01",
                "seq": 1,
                "type": "SESSION_START",
                "ts": "2026-12-10T23:00:00+06:00",
                "received_at": "2026-12-10T23:00:00+06:00",
                "config": {
                    "night_start": "2026-12-10T23:00:00+06:00",
                    "night_end": "2026-12-11T06:00:00+06:00",
                    "hold_capacity_per_hour": 10,
                    "gap_timeout_ms": 1500,
                    "accounts": [{"account_id": "A-1", "customer_id": "C-1", "balance": 1000}],
                    "rules": {
                        "version": "R-1",
                        "default": {"decision": "APPROVE", "reason": "NONE"},
                        "rules": [
                            {
                                "id": "R-PAID",
                                "priority": 10,
                                "enabled": True,
                                "text": "If whether this payee has already been paid by this customer equals true, then hold it as card testing and keep checking the rest.",
                            },
                            {
                                "id": "R-UNK",
                                "priority": 20,
                                "enabled": True,
                                "text": "If the number of earlier payments on this card for 99 Taka or less in the last 10 minutes is at least 2, then decline it as mule activity and don't check any further rules.",
                            },
                        ],
                    },
                },
            }
            assert (await client.post("/decide", json=start)).status_code == 200

            base_cust = {
                "id": "C-1",
                "segment": "GENERAL",
                "age_band": "26-35",
                "account_age_days": 100,
                "last_active_days": 1,
                "avg_monthly_out": 5000,
                "home_geo": "Dhaka",
            }
            # Transfer to previously-paid payee (first_seen non-null -> is_new=False -> R-PAID matches!)
            t_paid = {
                "session_id": "reg-e2e-01",
                "seq": 2,
                "type": "TRANSFER",
                "ts": "2026-12-10T23:01:00+06:00",
                "received_at": "2026-12-10T23:01:00+06:00",
                "customer": base_cust,
                "account_id": "A-1",
                "amount": 10,
                "rail": "NPSB",
                "device_id": "D-1",
                "geo": "Dhaka",
                "counterparty": {"account_id": "EXT-1", "bank": "Nodi", "name": "Tariq", "first_seen": "2026-12-08"},
            }
            r2 = await client.post("/decide", json=t_paid)
            assert r2.status_code == 200
            b2 = r2.json()
            assert b2["decision"] == "HOLD"
            assert b2["matched_rules"] == ["R-PAID"]
            assert b2["facts"] == {"counterparty.is_new": False}

            # Non-transfer (BILL_PAY): counterparty.is_new is missing (None), so R-PAID must NOT match!
            b_ev = {
                "session_id": "reg-e2e-01",
                "seq": 3,
                "type": "BILL_PAY",
                "ts": "2026-12-10T23:02:00+06:00",
                "received_at": "2026-12-10T23:02:00+06:00",
                "customer": base_cust,
                "account_id": "A-1",
                "amount": 5,
                "biller_category": "ELECTRICITY",
            }
            r3 = await client.post("/decide", json=b_ev)
            assert r3.status_code == 200
            b3 = r3.json()
            assert b3["decision"] == "APPROVE"
            assert b3["matched_rules"] == []
            assert b3["facts"] == {"counterparty.is_new": None}

    asyncio.run(_run())
