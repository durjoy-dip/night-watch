"""Regression suite for the official 8:31 PM organizer clarifications:
1. Strictest decision wins: DECLINE > HOLD > APPROVE (preserving all matched_rules in evaluation order).
2. reason_codes includes reasons ONLY from matched rules whose decision equals the winning rule-engine decision.
3. Duplicate identity compares session_id, seq, and payload excluding only top-level received_at.
"""

from __future__ import annotations

import asyncio
import copy

import httpx

from nightwatch.api import create_app
from .test_night0_and_api import _customer, _start_event, _ts


def _transfer(
    session_id: str,
    seq: int,
    *,
    amount: int = 1000,
    ts_sec: int = 20,
    recv_sec: int = 21,
    memo: str | None = "note",
) -> dict:
    ev = {
        "session_id": session_id,
        "seq": seq,
        "type": "TRANSFER",
        "ts": _ts(ts_sec),
        "received_at": _ts(recv_sec),
        "customer": _customer("C-1"),
        "account_id": "A-1",
        "amount": amount,
        "rail": "NPSB",
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {"account_id": "X-1", "bank": "Bank", "name": "Payee", "first_seen": None},
    }
    if memo is not None:
        ev["memo"] = memo
    return ev


def test_winning_decision_reasons_only_mixed_severities_capacity_override_and_freeze():
    """Verify reason_codes filters strictly to winning-decision rules across DECLINE, HOLD, APPROVE, and capacity override."""
    async def run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            start = {
                "session_id": "S-clarify-reasons",
                "seq": 1,
                "type": "SESSION_START",
                "ts": _ts(0),
                "received_at": _ts(0),
                "config": {
                    "night_start": "2026-12-10T22:00:00+06:00",
                    "night_end": "2026-12-11T04:00:00+06:00",
                    "hold_capacity_per_hour": 1,
                    "gap_timeout_ms": 1500,
                    "accounts": [{"account_id": "A-1", "customer_id": "C-1", "balance": 100000}],
                    "rules": {
                        "version": "V-1",
                        "default": {"decision": "HOLD", "reason": "DORMANT_REACTIVATION"},
                        "rules": [
                            {
                                "id": "R-10-approve",
                                "priority": 10,
                                "enabled": True,
                                "text": "If the amount is at least 100 Taka, approve it as card testing, and keep checking the rest.",
                            },
                            {
                                "id": "R-20-hold-a",
                                "priority": 20,
                                "enabled": True,
                                "text": "If the amount is at least 500 Taka, hold it for the analysts as a social engineering scam, and keep checking the rest.",
                            },
                            {
                                "id": "R-25-hold-b",
                                "priority": 25,
                                "enabled": True,
                                "text": "If the amount is at least 600 Taka, hold it for the analysts as a dormant reactivation, and keep checking the rest.",
                            },
                            {
                                "id": "R-30-decline-none",
                                "priority": 30,
                                "enabled": True,
                                "text": "If the amount is at least 2000 Taka, decline it with no fraud reason, and keep checking the rest.",
                            },
                            {
                                "id": "R-40-decline-ato",
                                "priority": 40,
                                "enabled": True,
                                "text": "If the amount is at least 5000 Taka, decline it as an account takeover, and keep checking the rest.",
                            },
                            {
                                "id": "R-50-decline-mule",
                                "priority": 50,
                                "enabled": True,
                                "text": "If the amount is at least 6000 Taka, decline it as mule activity, freeze the account, and keep checking the rest.",
                            },
                            {
                                "id": "R-60-decline-ato-dup",
                                "priority": 60,
                                "enabled": True,
                                "text": "If the amount is at least 7000 Taka, decline it as an account takeover, and don't check any further rules.",
                            },
                            {
                                "id": "R-70-unreachable-after-stop",
                                "priority": 70,
                                "enabled": True,
                                "text": "If the amount is at least 7000 Taka, decline it as card testing, and keep checking the rest.",
                            },
                        ],
                    },
                },
            }
            assert (await c.post("/decide", json=start)).status_code == 200

            # 1. Zero matches -> default decision & reason
            r_def = (await c.post("/decide", json=_transfer("S-clarify-reasons", 2, amount=50, ts_sec=5, recv_sec=5))).json()
            assert r_def["decision"] == "HOLD"
            assert r_def["reason_codes"] == ["DORMANT_REACTIVATION"]
            assert r_def["matched_rules"] == []
            assert r_def["balance_after"] == 99950  # consumes the single hourly hold capacity slot!

            # 2. APPROVE (CARD_TESTING) + two HOLD rules match, while hourly HOLD capacity is now exhausted:
            # Rule engine winner is HOLD with ["SOCIAL_ENGINEERING_SCAM", "DORMANT_REACTIVATION"] (excluding APPROVE's CARD_TESTING),
            # then HOLD_CAPACITY_EXCEEDED overrides decision to APPROVE and reason_codes to ["HOLD_CAPACITY_EXCEEDED"]!
            r_cap = (await c.post("/decide", json=_transfer("S-clarify-reasons", 3, amount=800, ts_sec=10, recv_sec=10))).json()
            assert r_cap["decision"] == "APPROVE"
            assert r_cap["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
            assert r_cap["matched_rules"] == ["R-10-approve", "R-20-hold-a", "R-25-hold-b"]
            assert r_cap["balance_after"] == 99150

            # 3. Next hour (capacity fresh): APPROVE (CARD_TESTING) + two HOLD rules -> HOLD wins, only HOLD reasons survive!
            r_hold = (await c.post("/decide", json=_transfer("S-clarify-reasons", 4, amount=800, ts_sec=3700, recv_sec=3700))).json()
            assert r_hold["decision"] == "HOLD"
            assert r_hold["reason_codes"] == ["SOCIAL_ENGINEERING_SCAM", "DORMANT_REACTIVATION"]
            assert r_hold["matched_rules"] == ["R-10-approve", "R-20-hold-a", "R-25-hold-b"]

            # 4. APPROVE + HOLDs + DECLINE(NONE) -> DECLINE wins, lower HOLD/APPROVE reasons excluded, winning reason is ["NONE"]!
            r_dec_none = (await c.post("/decide", json=_transfer("S-clarify-reasons", 5, amount=2500, ts_sec=3710, recv_sec=3710))).json()
            assert r_dec_none["decision"] == "DECLINE"
            assert r_dec_none["reason_codes"] == ["NONE"]
            assert r_dec_none["matched_rules"] == ["R-10-approve", "R-20-hold-a", "R-25-hold-b", "R-30-decline-none"]
            assert r_dec_none["actions"] == []

            # 5. APPROVE + HOLDs + multiple DECLINEs (NONE, ATO, MULE+freeze, ATO+stop) ->
            # DECLINE wins, reasons only from DECLINEs in first-match order ["ACCOUNT_TAKEOVER", "MULE_ACTIVITY"], stops before R-70, freezes!
            r_dec_multi = (await c.post("/decide", json=_transfer("S-clarify-reasons", 6, amount=8000, ts_sec=3720, recv_sec=3720))).json()
            assert r_dec_multi["decision"] == "DECLINE"
            assert r_dec_multi["reason_codes"] == ["ACCOUNT_TAKEOVER", "MULE_ACTIVITY"]
            assert r_dec_multi["matched_rules"] == [
                "R-10-approve",
                "R-20-hold-a",
                "R-25-hold-b",
                "R-30-decline-none",
                "R-40-decline-ato",
                "R-50-decline-mule",
                "R-60-decline-ato-dup",
            ]
            assert r_dec_multi["actions"] == [{"type": "FREEZE", "account_id": "A-1"}]


def test_906pm_none_exclusion_with_multiple_winning_reasons_and_none_fallback():
    """Official 9:06 PM clarification: after filtering to winning-decision rules, exclude NONE if any
    non-NONE winning reason remains (whether NONE came first, middle, or last); otherwise return ['NONE']."""
    async def run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            start = {
                "session_id": "S-906-none",
                "seq": 1,
                "type": "SESSION_START",
                "ts": _ts(0),
                "received_at": _ts(0),
                "config": {
                    "night_start": "2026-12-10T22:00:00+06:00",
                    "night_end": "2026-12-11T04:00:00+06:00",
                    "hold_capacity_per_hour": 10,
                    "gap_timeout_ms": 1500,
                    "accounts": [{"account_id": "A-1", "customer_id": "C-1", "balance": 100000}],
                    "rules": {
                        "version": "V-906",
                        "default": {"decision": "APPROVE", "reason": "NONE"},
                        "rules": [
                            {
                                "id": "R-1-hold-none-first",
                                "priority": 10,
                                "enabled": True,
                                "text": "If the amount is at least 100 Taka, hold it for the analysts with no fraud reason, and keep checking the rest.",
                            },
                            {
                                "id": "R-2-hold-none-second",
                                "priority": 20,
                                "enabled": True,
                                "text": "If the amount is at least 200 Taka, hold it for the analysts with no fraud reason, and keep checking the rest.",
                            },
                            {
                                "id": "R-3-hold-scam",
                                "priority": 30,
                                "enabled": True,
                                "text": "If the amount is at least 500 Taka, hold it for the analysts as a social engineering scam, and keep checking the rest.",
                            },
                            {
                                "id": "R-4-hold-none-trailing",
                                "priority": 40,
                                "enabled": True,
                                "text": "If the amount is at least 500 Taka, hold it for the analysts with no fraud reason, and keep checking the rest.",
                            },
                            {
                                "id": "R-5-hold-mule",
                                "priority": 50,
                                "enabled": True,
                                "text": "If the amount is at least 1000 Taka, hold it for the analysts as mule activity, and keep checking the rest.",
                            },
                        ],
                    },
                },
            }
            assert (await c.post("/decide", json=start)).status_code == 200

            # Multiple winning HOLD rules all having NONE -> returns ["NONE"]
            r_all_none = (await c.post("/decide", json=_transfer("S-906-none", 2, amount=300, ts_sec=10, recv_sec=10))).json()
            assert r_all_none["decision"] == "HOLD"
            assert r_all_none["matched_rules"] == ["R-1-hold-none-first", "R-2-hold-none-second"]
            assert r_all_none["reason_codes"] == ["NONE"]

            # Winning HOLD rules have [NONE, NONE, SOCIAL_ENGINEERING_SCAM, NONE] -> excludes NONE -> ["SOCIAL_ENGINEERING_SCAM"]
            r_one_real = (await c.post("/decide", json=_transfer("S-906-none", 3, amount=700, ts_sec=20, recv_sec=20))).json()
            assert r_one_real["decision"] == "HOLD"
            assert r_one_real["matched_rules"] == [
                "R-1-hold-none-first",
                "R-2-hold-none-second",
                "R-3-hold-scam",
                "R-4-hold-none-trailing",
            ]
            assert r_one_real["reason_codes"] == ["SOCIAL_ENGINEERING_SCAM"]

            # Winning HOLD rules have [NONE, NONE, SOCIAL_ENGINEERING_SCAM, NONE, MULE_ACTIVITY] -> ["SOCIAL_ENGINEERING_SCAM", "MULE_ACTIVITY"]
            r_two_real = (await c.post("/decide", json=_transfer("S-906-none", 4, amount=1500, ts_sec=30, recv_sec=30))).json()
            assert r_two_real["decision"] == "HOLD"
            assert r_two_real["matched_rules"] == [
                "R-1-hold-none-first",
                "R-2-hold-none-second",
                "R-3-hold-scam",
                "R-4-hold-none-trailing",
                "R-5-hold-mule",
            ]
            assert r_two_real["reason_codes"] == ["SOCIAL_ENGINEERING_SCAM", "MULE_ACTIVITY"]

    asyncio.run(run())

    asyncio.run(run())


def test_changed_received_at_duplicates_across_pending_committed_422_post_end_and_mismatches():
    """Verify duplicate detection ignores only top-level received_at across pending, committed, 422, and post-end states."""
    async def run():
        app = create_app()
        reg = app.state.registry
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            start = _start_event(
                "S-dup-recv",
                rule_text="If the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from this account in the 10 minutes before this event is at least 1, hold it as mule activity, and keep checking the rest.",
                accounts=[{"account_id": "A-1", "customer_id": "C-1", "balance": 10000}],
            )
            assert (await c.post("/decide", json=start)).status_code == 200
            # Start duplicate with different received_at replays ACK
            start_dup = {**copy.deepcopy(start), "received_at": _ts(45)}
            assert (await c.post("/decide", json=start_dup)).status_code == 200

            # 1. Concurrent pending duplicate with changed received_at (while buffered behind missing seq 2)
            ev3_first = _transfer("S-dup-recv", 3, amount=1000, ts_sec=30, recv_sec=31)
            ev3_First_snapshot = copy.deepcopy(ev3_first)
            ev3_dup_pending = {**copy.deepcopy(ev3_first), "received_at": _ts(55)}

            task3_a = asyncio.create_task(c.post("/decide", json=ev3_first))
            await asyncio.sleep(0.03)
            assert not task3_a.done()
            # Ensure stored pending event was NOT mutated by duplicate arrival
            task3_b = asyncio.create_task(c.post("/decide", json=ev3_dup_pending))
            await asyncio.sleep(0.02)
            assert reg.sessions["S-dup-recv"].pending[3].event == ev3_First_snapshot

            # Pending genuine conflict (different amount, even with same or different received_at) -> 409 PAYLOAD_MISMATCH
            ev3_conflict = {**copy.deepcopy(ev3_first), "amount": 2000, "received_at": _ts(56)}
            r_pend_conf = await c.post("/decide", json=ev3_conflict)
            assert r_pend_conf.status_code == 409 and r_pend_conf.json() == {"error": "PAYLOAD_MISMATCH"}

            # Unblock seq 3 by sending seq 2
            ev2 = _transfer("S-dup-recv", 2, amount=500, ts_sec=20, recv_sec=22)
            r2 = await c.post("/decide", json=ev2)
            assert r2.status_code == 200 and r2.json()["decision"] == "APPROVE" and r2.json()["balance_after"] == 9500

            r3_a, r3_b = await asyncio.gather(task3_a, task3_b)
            assert r3_a.status_code == 200 and r3_b.status_code == 200
            assert r3_a.json() == r3_b.json()
            assert r3_a.json()["decision"] == "HOLD"
            assert r3_a.json()["balance_after"] == 8500  # debited/reserved ONCE, not twice!
            assert r3_a.json()["facts"] == {"f.out_count_10m": 1}

            # 2. Committed duplicate with changed received_at AFTER rules change
            upd4 = {
                "session_id": "S-dup-recv", "seq": 4, "type": "RULES_UPDATE",
                "ts": _ts(60), "received_at": _ts(61),
                "rules": {
                    "version": "V-2",
                    "default": {"decision": "DECLINE", "reason": "CARD_TESTING"},
                    "rules": [],
                },
            }
            assert (await c.post("/decide", json=upd4)).status_code == 200

            ev2_later_dup = {**copy.deepcopy(ev2), "received_at": _ts(120)}
            r2_replay = await c.post("/decide", json=ev2_later_dup)
            assert r2_replay.status_code == 200 and r2_replay.json() == r2.json()

            # 3. Cached 422 duplicate with changed received_at
            bad_upd5 = {
                "session_id": "S-dup-recv", "seq": 5, "type": "RULES_UPDATE",
                "ts": _ts(70), "received_at": _ts(71),
                "rules": {
                    "version": "V-bad",
                    "default": {"decision": "APPROVE", "reason": "NONE"},
                    "rules": [{"id": "R-bad", "priority": 1, "enabled": True, "text": "invalid rule without outcome"}],
                },
            }
            r5 = await c.post("/decide", json=bad_upd5)
            assert r5.status_code == 422 and r5.json() == {"error": "COMPILATION_FAILED"}
            bad_upd5_dup = {**copy.deepcopy(bad_upd5), "received_at": _ts(150)}
            r5_dup = await c.post("/decide", json=bad_upd5_dup)
            assert r5_dup.status_code == 422 and r5_dup.json() == {"error": "COMPILATION_FAILED"}

            # 4. Nested field named "received_at" MUST NOT be ignored (only top-level received_at is excluded!)
            ev6 = _transfer("S-dup-recv", 6, amount=100, ts_sec=80, recv_sec=81)
            ev6["extra_meta"] = {"received_at": "nested-1"}
            r6 = await c.post("/decide", json=ev6)
            assert r6.status_code == 200
            ev6_top_changed = {**copy.deepcopy(ev6), "received_at": _ts(180)}
            assert (await c.post("/decide", json=ev6_top_changed)).json() == r6.json()

            ev6_nested_changed = copy.deepcopy(ev6_top_changed)
            ev6_nested_changed["extra_meta"]["received_at"] = "nested-2"
            r6_nested_conf = await c.post("/decide", json=ev6_nested_changed)
            assert r6_nested_conf.status_code == 409 and r6_nested_conf.json() == {"error": "PAYLOAD_MISMATCH"}

            # Genuine field mismatches (ts, memo null vs absent, amount) -> 409 PAYLOAD_MISMATCH
            for mut in (
                {"ts": _ts(79)},
                {"memo": None},
                {"memo": "different"},
                {"amount": 101},
            ):
                bad_dup = {**copy.deepcopy(ev6), **mut, "received_at": _ts(190)}
                r_mm = await c.post("/decide", json=bad_dup)
                assert r_mm.status_code == 409 and r_mm.json() == {"error": "PAYLOAD_MISMATCH"}, mut

            # Duplicate with invalid received_at (< ts or null) -> 400
            bad_recv_lt = {**copy.deepcopy(ev6), "received_at": _ts(75)}
            assert (await c.post("/decide", json=bad_recv_lt)).status_code == 400
            bad_recv_null = {**copy.deepcopy(ev6), "received_at": None}
            assert (await c.post("/decide", json=bad_recv_null)).status_code == 400

            # 5. Post-SESSION_END duplicates with changed received_at (200 and 422)
            end7 = {"session_id": "S-dup-recv", "seq": 7, "type": "SESSION_END", "ts": _ts(200), "received_at": _ts(201)}
            assert (await c.post("/decide", json=end7)).status_code == 200
            assert (await c.post("/decide", json={**end7, "received_at": _ts(300)})).status_code == 200
            assert (await c.post("/decide", json={**copy.deepcopy(ev3_first), "received_at": _ts(305)})).json() == r3_a.json()
            assert (await c.post("/decide", json={**copy.deepcopy(bad_upd5), "received_at": _ts(310)})).status_code == 422

    asyncio.run(run())
