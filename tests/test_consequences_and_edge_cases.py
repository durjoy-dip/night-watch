"""Tests for multi-stage consequences, midnight capacity rollover, priority ties, stop semantics, and read sets."""

from __future__ import annotations

import asyncio

import httpx

from nightwatch.api import create_app
from .test_night0_and_api import _customer


def test_two_stage_fraud_consequence_across_customers_and_midnight_hold_rollover():
    """Verify fraud confirmation across customers, hold-capacity exhaustion, and Dhaka midnight reset."""
    async def run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            start = {
                "session_id": "S-conseq",
                "seq": 1,
                "type": "SESSION_START",
                "ts": "2026-12-10T23:50:00+06:00",
                "received_at": "2026-12-10T23:50:00+06:00",
                "config": {
                    "night_start": "2026-12-10T23:50:00+06:00",
                    "night_end": "2026-12-11T04:00:00+06:00",
                    "hold_capacity_per_hour": 1,
                    "gap_timeout_ms": 1500,
                    "accounts": [
                        {"account_id": "A-1", "customer_id": "C-1", "balance": 50000},
                        {"account_id": "A-2", "customer_id": "C-2", "balance": 50000},
                    ],
                    "rules": {
                        "version": "V-1",
                        "default": {"decision": "APPROVE", "reason": "NONE"},
                        "rules": [
                            {
                                "id": "R-CONFIRMED",
                                "priority": 5,
                                "enabled": True,
                                "text": "If whether analysts have confirmed this payee as fraudulent equals true, decline it as mule activity, freeze the account, and don't check any further rules.",
                            },
                            {
                                "id": "R-NEW-PAYEE",
                                "priority": 10,
                                "enabled": True,
                                "text": "If it's a transfer to a payee this customer has never paid before, hold it for the analysts as a social engineering scam, and keep checking the rest.",
                            },
                        ],
                    },
                },
            }
            assert (await c.post("/decide", json=start)).status_code == 200

            # Seq 2 at 23:55 -> uses the single HOLD slot for hour 2026-12-10T23
            t2 = {
                "session_id": "S-conseq", "seq": 2, "type": "TRANSFER",
                "ts": "2026-12-10T23:55:00+06:00", "received_at": "2026-12-10T23:55:01+06:00",
                "customer": _customer("C-1"), "account_id": "A-1", "amount": 10000,
                "rail": "NPSB", "device_id": "D-1", "geo": "Dhaka",
                "counterparty": {"account_id": "X-MULE", "bank": "Other", "name": "Mule", "first_seen": None},
            }
            r2 = (await c.post("/decide", json=t2)).json()
            assert r2["decision"] == "HOLD"
            assert r2["reason_codes"] == ["SOCIAL_ENGINEERING_SCAM"]
            assert r2["matched_rules"] == ["R-NEW-PAYEE"]
            assert r2["balance_after"] == 40000
            assert r2["facts"] == {"counterparty.confirmed_fraud": False, "counterparty.is_new": True}

            # Seq 3: Analyst resolves seq 2 as FRAUD -> releases 10000 to A-1, confirms X-MULE, does NOT refund 23:xx capacity
            v3 = {
                "session_id": "S-conseq", "seq": 3, "type": "ANALYST_VERDICT",
                "ts": "2026-12-10T23:57:00+06:00", "received_at": "2026-12-10T23:57:00+06:00",
                "ref_seq": 2, "verdict": "FRAUD",
            }
            assert (await c.post("/decide", json=v3)).status_code == 200

            # Seq 4 at 23:59 -> C-1 sends to a benign new payee X-CLEAN, but 23:xx hold capacity is still exhausted!
            t4 = {
                **t2, "seq": 4, "ts": "2026-12-10T23:59:59+06:00", "received_at": "2026-12-10T23:59:59+06:00",
                "amount": 5000,
                "counterparty": {"account_id": "X-CLEAN", "bank": "Other", "name": "Clean", "first_seen": None},
            }
            r4 = (await c.post("/decide", json=t4)).json()
            assert r4["decision"] == "APPROVE"
            assert r4["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
            assert r4["matched_rules"] == ["R-NEW-PAYEE"]
            assert r4["balance_after"] == 45000  # 50000 (after FRAUD release) - 5000

            # Seq 5 at 00:00:00 (1 second later, Dhaka midnight!) -> capacity resets for 2026-12-11T00!
            t5 = {
                **t4, "seq": 5, "ts": "2026-12-11T00:00:00+06:00", "received_at": "2026-12-11T00:00:00+06:00",
                "amount": 3000,
            }
            r5 = (await c.post("/decide", json=t5)).json()
            assert r5["decision"] == "HOLD"
            assert r5["reason_codes"] == ["SOCIAL_ENGINEERING_SCAM"]
            assert r5["balance_after"] == 42000

            # Seq 6: Second-stage attack on A-2 (C-2) to X-MULE -> caught immediately by R-CONFIRMED, freezes A-2!
            t6 = {
                "session_id": "S-conseq", "seq": 6, "type": "TRANSFER",
                "ts": "2026-12-11T00:02:00+06:00", "received_at": "2026-12-11T00:02:00+06:00",
                "customer": _customer("C-2"), "account_id": "A-2", "amount": 20000,
                "rail": "BEFTN", "device_id": "D-2", "geo": "Dhaka",
                "counterparty": {"account_id": "X-MULE", "bank": "Other", "name": "Mule", "first_seen": "2026-11-01"},
            }
            r6 = (await c.post("/decide", json=t6)).json()
            assert r6["decision"] == "DECLINE"
            assert r6["reason_codes"] == ["MULE_ACTIVITY"]
            assert r6["matched_rules"] == ["R-CONFIRMED"]
            assert r6["actions"] == [{"type": "FREEZE", "account_id": "A-2"}]
            assert r6["balance_after"] == 50000
            assert r6["facts"] == {"counterparty.confirmed_fraud": True, "counterparty.is_new": False}

    asyncio.run(run())


def test_priority_codepoint_ties_multi_match_aggregation_stop_and_complete_read_set():
    """Verify (priority, id) code-point sort, multi-match severity/reasons, stop short-circuit, and full read_set."""
    async def run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            start = {
                "session_id": "S-multi",
                "seq": 1,
                "type": "SESSION_START",
                "ts": "2026-12-10T22:00:00+06:00",
                "received_at": "2026-12-10T22:00:00+06:00",
                "config": {
                    "night_start": "2026-12-10T22:00:00+06:00",
                    "night_end": "2026-12-11T04:00:00+06:00",
                    "hold_capacity_per_hour": 10,
                    "gap_timeout_ms": 1500,
                    "accounts": [{"account_id": "A-1", "customer_id": "C-1", "balance": 10000}],
                    "rules": {
                        "version": "V-multi",
                        "default": {"decision": "HOLD", "reason": "DORMANT_REACTIVATION"},
                        "rules": [
                            # Priority 10 tie: "R-10" < "R-2" in Unicode code-point order!
                            {
                                "id": "R-2",
                                "priority": 10,
                                "enabled": True,
                                "text": "If the amount is at least 500 Taka, hold it for the analysts as card testing, and keep checking the rest.",
                            },
                            {
                                "id": "R-10",
                                "priority": 10,
                                "enabled": True,
                                "text": "If the amount is at least 5000 Taka, decline it as an account takeover, and don't check any further rules.",
                            },
                            {
                                "id": "R-20-approve",
                                "priority": 20,
                                "enabled": True,
                                "text": "If the hour on the Dhaka clock when the payment happened is at least 20, approve it with no fraud reason, and keep checking the rest.",
                            },
                            {
                                "id": "R-30-decline",
                                "priority": 30,
                                "enabled": True,
                                "text": "If the amount is at least 1000 Taka, decline it as mule activity, freeze the account, and don't check any further rules.",
                            },
                            {
                                "id": "R-40-after-stop",
                                "priority": 40,
                                "enabled": True,
                                "text": "If the number of earlier bill payments made from this account in the 20 minutes before this event is at least 0, hold it for the analysts as a dormant reactivation, and keep checking the rest.",
                            },
                            {
                                "id": "R-50-disabled",
                                "priority": 50,
                                "enabled": False,
                                "text": "If what is available to spend on the account immediately before this payment is at least 1 Taka, decline it as card testing, and don't check any further rules.",
                            },
                        ],
                    },
                },
            }
            assert (await c.post("/decide", json=start)).status_code == 200

            # Event 1: amount = 300 -> only R-20-approve and R-40-after-stop match!
            # Wait: R-20-approve (APPROVE, NONE) + R-40-after-stop (HOLD, DORMANT_REACTIVATION) -> HOLD, ["DORMANT_REACTIVATION"]
            # What if amount = 300 and we first test only R-20-approve? Here R-40 also matches because bills_20m == 0 >= 0.
            # Notice read_set MUST contain txn.hour AND f.bills_20m, and MUST NOT contain disabled account.balance!
            ev2 = {
                "session_id": "S-multi", "seq": 2, "type": "BILL_PAY",
                "ts": "2026-12-10T22:10:00+06:00", "received_at": "2026-12-10T22:10:00+06:00",
                "customer": _customer("C-1"), "account_id": "A-1", "amount": 1500,
                "biller_category": "GAS",
            }
            # On amount=1500:
            # - R-10 (prio 10, stop=True, >=5000): does NOT match, so stop does NOT trigger!
            # - R-2 (prio 10, stop=False, >=500): MATCHES (HOLD, CARD_TESTING)
            # - R-20-approve (prio 20, stop=False, hour>=20): MATCHES (APPROVE, NONE)
            # - R-30-decline (prio 30, stop=True, >=1000): MATCHES (DECLINE, MULE_ACTIVITY, freeze=True) -> STOPS!
            # - R-40-after-stop (prio 40): NOT evaluated because R-30 stopped, BUT f.bills_20m IS STILL IN facts!
            r2 = (await c.post("/decide", json=ev2)).json()
            assert r2["decision"] == "DECLINE"
            assert r2["reason_codes"] == ["CARD_TESTING", "MULE_ACTIVITY"]
            assert r2["matched_rules"] == ["R-2", "R-20-approve", "R-30-decline"]
            assert r2["actions"] == [{"type": "FREEZE", "account_id": "A-1"}]
            assert list(r2["facts"].keys()) == ["txn.hour", "f.bills_20m"]
            assert r2["facts"] == {"txn.hour": 22, "f.bills_20m": 0}

    asyncio.run(run())
