"""End-to-end HTTP tests for Night 0 replay, strict validation, and error transitions."""

from __future__ import annotations

import asyncio
import copy
import json
from pathlib import Path
import socket
import threading
import time

import httpx
import pytest
import uvicorn

from nightwatch.api import create_app


NIGHT_0_PATH = Path(__file__).resolve().parent.parent / "specs" / "Night_Watch_Night_0.json"


def _customer(cid: str = "C-1") -> dict:
    return {
        "id": cid,
        "segment": "SALARIED",
        "age_band": "26-35",
        "account_age_days": 400,
        "last_active_days": 2,
        "avg_monthly_out": 20000,
        "home_geo": "Dhaka",
    }


def _ts(sec: int) -> str:
    mm, ss = divmod(sec, 60)
    hh, mm = divmod(mm, 60)
    return f"2026-12-10T{22 + hh:02d}:{mm:02d}:{ss:02d}+06:00"


def _start_event(
    session_id: str = "S-val",
    *,
    rule_text: str = "If the amount is at least 50000 Taka, hold it for the analysts as mule activity, and keep checking the rest.",
    enabled: bool = True,
    gap_timeout_ms: int = 1500,
    hold_capacity: int = 5,
    accounts: list[dict] | None = None,
) -> dict:
    return {
        "session_id": session_id,
        "seq": 1,
        "type": "SESSION_START",
        "ts": _ts(0),
        "received_at": _ts(0),
        "config": {
            "night_start": "2026-12-10T22:00:00+06:00",
            "night_end": "2026-12-11T04:00:00+06:00",
            "hold_capacity_per_hour": hold_capacity,
            "gap_timeout_ms": gap_timeout_ms,
            "accounts": accounts if accounts is not None else [
                {"account_id": "A-1", "customer_id": "C-1", "balance": 100000},
                {"account_id": "A-2", "customer_id": "C-2", "balance": 50000},
            ],
            "rules": {
                "version": "V-1",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [
                    {"id": "R-1", "priority": 10, "enabled": enabled, "text": rule_text}
                ],
            },
        },
    }


def _valid_events(session_id: str = "S-val") -> dict[str, dict]:
    return {
        "LOGIN": {
            "session_id": session_id, "seq": 2, "type": "LOGIN",
            "ts": _ts(10), "received_at": _ts(11),
            "customer": _customer(), "device_id": "D-1", "geo": "Dhaka", "success": True,
        },
        "DEVICE_CHANGE": {
            "session_id": session_id, "seq": 2, "type": "DEVICE_CHANGE",
            "ts": _ts(10), "received_at": _ts(10),
            "customer": _customer(), "old_device_id": "D-1", "new_device_id": "D-2",
        },
        "SIM_SWAP": {
            "session_id": session_id, "seq": 2, "type": "SIM_SWAP",
            "ts": _ts(10), "received_at": _ts(10),
            "customer": _customer(),
        },
        "PASSWORD_RESET": {
            "session_id": session_id, "seq": 2, "type": "PASSWORD_RESET",
            "ts": _ts(10), "received_at": _ts(10),
            "customer": _customer(), "device_id": "D-1", "method": "SMS_OTP",
        },
        "BENEFICIARY_ADD": {
            "session_id": session_id, "seq": 2, "type": "BENEFICIARY_ADD",
            "ts": _ts(10), "received_at": _ts(10),
            "customer": _customer(),
            "beneficiary": {"account_id": "X-99", "bank": "Pubali", "name": "Rahim"},
        },
        "TRANSFER": {
            "session_id": session_id, "seq": 2, "type": "TRANSFER",
            "ts": _ts(10), "received_at": _ts(12),
            "customer": _customer(), "account_id": "A-1", "amount": 500,
            "rail": "NPSB", "device_id": "D-1", "geo": "Dhaka",
            "counterparty": {"account_id": "X-99", "bank": "Pubali", "name": "Rahim", "first_seen": None},
            "memo": "rent",
        },
        "MFS_CASHOUT": {
            "session_id": session_id, "seq": 2, "type": "MFS_CASHOUT",
            "ts": _ts(10), "received_at": _ts(10),
            "customer": _customer(), "account_id": "A-1", "amount": 500,
            "agent_id": "AG-1", "geo": "Dhaka",
        },
        "CARD_TXN": {
            "session_id": session_id, "seq": 2, "type": "CARD_TXN",
            "ts": _ts(10), "received_at": _ts(10),
            "customer": _customer(), "account_id": "A-1", "amount": 500,
            "card_id": "CARD-1",
            "merchant": {"id": "M-1", "category": "GROCERY", "country": "BD"},
            "entry_mode": "POS",
        },
        "BILL_PAY": {
            "session_id": session_id, "seq": 2, "type": "BILL_PAY",
            "ts": _ts(10), "received_at": _ts(10),
            "customer": _customer(), "account_id": "A-1", "amount": 500,
            "biller_category": "ELECTRICITY",
        },
        "SALARY_CREDIT": {
            "session_id": session_id, "seq": 2, "type": "SALARY_CREDIT",
            "ts": _ts(10), "received_at": _ts(10),
            "customer": _customer(), "account_id": "A-1", "amount": 5000,
            "source": "Tech Ltd",
        },
        "REMITTANCE_IN": {
            "session_id": session_id, "seq": 2, "type": "REMITTANCE_IN",
            "ts": _ts(10), "received_at": _ts(10),
            "customer": _customer(), "account_id": "A-1", "amount": 5000,
            "source_country": "MY",
        },
        "ANALYST_VERDICT": {
            "session_id": session_id, "seq": 2, "type": "ANALYST_VERDICT",
            "ts": _ts(10), "received_at": _ts(10),
            "ref_seq": 99, "verdict": "FRAUD",
        },
        "RULES_UPDATE": {
            "session_id": session_id, "seq": 2, "type": "RULES_UPDATE",
            "ts": _ts(10), "received_at": _ts(10),
            "rules": {
                "version": "V-2",
                "default": {"decision": "APPROVE", "reason": "NONE"},
                "rules": [],
            },
        },
        "SESSION_END": {
            "session_id": session_id, "seq": 2, "type": "SESSION_END",
            "ts": _ts(10), "received_at": _ts(10),
        },
    }


@pytest.mark.skipif(not NIGHT_0_PATH.is_file(), reason="Private Night 0 fixture not present")
def test_night_0_exact_concurrent_wave_over_real_tcp_http():
    """Run Night 0 over an actual uvicorn TCP socket following waves[0].order == [4, 3]."""
    fixture = json.loads(NIGHT_0_PATH.read_text(encoding="utf-8"))
    assert fixture["waves"] == [{"kind": "ooo", "order": [4, 3]}]
    by_seq = {d["event"]["seq"]: d for d in fixture["deliveries"]}

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    app = create_app()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    try:
        # Wait for health readiness
        for _ in range(50):
            try:
                r = httpx.get(f"{base_url}/health", timeout=1.0)
                if r.status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.02)

        async def replay():
            async with httpx.AsyncClient(base_url=base_url, timeout=5.0) as client:
                for seq in (1, 2):
                    res = await client.post("/decide", json=by_seq[seq]["event"])
                    assert res.status_code == by_seq[seq]["status"]
                    assert res.json() == by_seq[seq]["body"]

                # Launch seq 4 first, verify it stays open while waiting for seq 3, then send seq 3 within 100ms
                task4 = asyncio.create_task(client.post("/decide", json=by_seq[4]["event"]))
                await asyncio.sleep(0.05)
                assert not task4.done(), "seq 4 returned prematurely before seq 3 arrived"
                task3 = asyncio.create_task(client.post("/decide", json=by_seq[3]["event"]))
                res4, res3 = await asyncio.gather(task4, task3)
                assert res3.status_code == by_seq[3]["status"] and res3.json() == by_seq[3]["body"]
                assert res4.status_code == by_seq[4]["status"] and res4.json() == by_seq[4]["body"]

                for seq in (5, 6, 7):
                    res = await client.post("/decide", json=by_seq[seq]["event"])
                    assert res.status_code == by_seq[seq]["status"]
                    assert res.json() == by_seq[seq]["body"]

        asyncio.run(replay())
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)


def test_malformed_json_and_envelope_errors():
    async def run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            for bad_raw in (b"{bad", b"[]", b"123", b'"str"', b"null", b'{"x": NaN}', b'{"x": Infinity}'):
                r = await c.post("/decide", content=bad_raw)
                assert r.status_code == 400 and r.json() == {"error": "MALFORMED_JSON"}

            # Missing envelope fields
            base = _start_event()
            for key in ("session_id", "seq", "type", "ts", "received_at"):
                missing = copy.deepcopy(base)
                del missing[key]
                r = await c.post("/decide", json=missing)
                assert r.status_code == 400 and r.json() == {"error": "MISSING_FIELD"}, key

                nulled = copy.deepcopy(base)
                nulled[key] = None
                r = await c.post("/decide", json=nulled)
                assert r.status_code == 400 and r.json() == {"error": "MISSING_FIELD"}, key

            # Invalid envelope field types/values
            for patch, expected_code in (
                ({"session_id": 99}, "INVALID_FIELD"),
                ({"seq": 0}, "INVALID_FIELD"),
                ({"seq": -3}, "INVALID_FIELD"),
                ({"seq": True}, "INVALID_FIELD"),
                ({"seq": 1.5}, "INVALID_FIELD"),
                ({"seq": "1"}, "INVALID_FIELD"),
                ({"type": 123}, "INVALID_FIELD"),
                ({"type": "NOT_AN_EVENT"}, "UNKNOWN_TYPE"),
                ({"ts": "2026-12-10T22:00:00Z"}, "INVALID_FIELD"),
                ({"ts": "2026-12-10T22:00:00.000+06:00"}, "INVALID_FIELD"),
                ({"ts": "2026-02-29T22:00:00+06:00"}, "INVALID_FIELD"),
                ({"ts": "2026-12-10T24:00:00+06:00"}, "INVALID_FIELD"),
                ({"ts": "2026-12-10T22:00:10+06:00", "received_at": "2026-12-10T22:00:09+06:00"}, "INVALID_FIELD"),
            ):
                bad = {**copy.deepcopy(base), **patch}
                r = await c.post("/decide", json=bad)
                assert r.status_code == 400 and r.json() == {"error": expected_code}, patch

            # Unknown session on valid non-start event
            login = _valid_events("S-never-started")["LOGIN"]
            r = await c.post("/decide", json=login)
            assert r.status_code == 400 and r.json() == {"error": "UNKNOWN_SESSION"}

    asyncio.run(run())


@pytest.mark.parametrize("kind", sorted(_valid_events().keys()))
def test_every_event_type_validation_and_repairability(kind):
    async def run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            assert (await c.post("/decide", json=_start_event(f"S-{kind}"))).status_code == 200
            valid = _valid_events(f"S-{kind}")[kind]

            # Remove one required field (other than envelope/optional memo) if the event has type-specific fields
            specific_keys = [k for k in valid if k not in ("session_id", "seq", "type", "ts", "received_at", "memo")]
            for key in specific_keys:
                broken = copy.deepcopy(valid)
                del broken[key]
                r = await c.post("/decide", json=broken)
                assert r.status_code == 400 and r.json() == {"error": "MISSING_FIELD"}, (kind, key)

                nulled = copy.deepcopy(valid)
                nulled[key] = None
                r = await c.post("/decide", json=nulled)
                assert r.status_code == 400 and r.json() == {"error": "MISSING_FIELD"}, (kind, key)

            # Sequence 2 must still be completely available after all 400 errors!
            ok = await c.post("/decide", json=valid)
            assert ok.status_code == 200

    asyncio.run(run())


def test_special_first_seen_optional_memo_accounts_and_extra_fields():
    async def run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            assert (await c.post("/decide", json=_start_event("S-spec"))).status_code == 200
            tr = _valid_events("S-spec")["TRANSFER"]

            # counterparty.first_seen key omitted -> MISSING_FIELD
            no_fs = copy.deepcopy(tr)
            del no_fs["counterparty"]["first_seen"]
            r = await c.post("/decide", json=no_fs)
            assert r.status_code == 400 and r.json() == {"error": "MISSING_FIELD"}

            # counterparty.first_seen malformed date -> INVALID_FIELD
            bad_fs = copy.deepcopy(tr)
            bad_fs["counterparty"]["first_seen"] = "2026-02-29"
            r = await c.post("/decide", json=bad_fs)
            assert r.status_code == 400 and r.json() == {"error": "INVALID_FIELD"}

            # memo wrong type -> INVALID_FIELD
            bad_memo = copy.deepcopy(tr)
            bad_memo["memo"] = 42
            r = await c.post("/decide", json=bad_memo)
            assert r.status_code == 400 and r.json() == {"error": "INVALID_FIELD"}

            # amount bool or zero -> INVALID_FIELD
            for bad_amt in (0, -5, True, False, 12.5):
                bad_a = copy.deepcopy(tr)
                bad_a["amount"] = bad_amt
                r = await c.post("/decide", json=bad_a)
                assert r.status_code == 400 and r.json() == {"error": "INVALID_FIELD"}

            # UNKNOWN_ACCOUNT for source and INTERNAL destination
            unk_src = copy.deepcopy(tr)
            unk_src["account_id"] = "A-999"
            r = await c.post("/decide", json=unk_src)
            assert r.status_code == 400 and r.json() == {"error": "UNKNOWN_ACCOUNT"}

            unk_dst = copy.deepcopy(tr)
            unk_dst["rail"] = "INTERNAL"
            unk_dst["counterparty"]["account_id"] = "X-ext"
            r = await c.post("/decide", json=unk_dst)
            assert r.status_code == 400 and r.json() == {"error": "UNKNOWN_ACCOUNT"}

            # Valid transfer with memo=None, valid first_seen date, and extra undocumented fields
            good = copy.deepcopy(tr)
            good["memo"] = None
            good["extra_top"] = {"nested_ignored": [1, 2, 3]}
            good["counterparty"]["first_seen"] = "2026-12-01"
            r = await c.post("/decide", json=good)
            assert r.status_code == 200
            assert r.json()["decision"] == "APPROVE"
            assert r.json()["balance_after"] == 99500

    asyncio.run(run())


def test_disabled_rules_skip_compilation_and_422_state_transitions():
    async def run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            # 1. Disabled rule with completely uncompilable text must NOT fail compilation or emit facts
            start_disabled = _start_event(
                "S-disabled",
                rule_text="THIS IS UNCOMPILABLE GIBBERISH WITHOUT ANY OUTCOME OR CONDITION ???",
                enabled=False,
            )
            r = await c.post("/decide", json=start_disabled)
            assert r.status_code == 200 and r.json()["decision"] == "ACK"
            tr = _valid_events("S-disabled")["TRANSFER"]
            r_tr = await c.post("/decide", json=tr)
            assert r_tr.status_code == 200
            assert r_tr.json()["decision"] == "APPROVE"
            assert r_tr.json()["facts"] == {}
            assert r_tr.json()["matched_rules"] == []

            # 2. Failed SESSION_START (422) consumes seq 1, replays 422 on duplicate, establishes accounts + default
            bad_start = _start_event("S-422", rule_text="Completely uncompilable enabled rule text", enabled=True)
            bad_start["config"]["rules"]["default"] = {"decision": "HOLD", "reason": "MULE_ACTIVITY"}
            r1 = await c.post("/decide", json=bad_start)
            assert r1.status_code == 422 and r1.json() == {"error": "COMPILATION_FAILED"}
            # Duplicate of seq 1 (including with a different received_at) replays identical 422
            r1_dup = await c.post("/decide", json=bad_start)
            assert r1_dup.status_code == 422 and r1_dup.json() == {"error": "COMPILATION_FAILED"}
            diff_recv_start = copy.deepcopy(bad_start)
            diff_recv_start["received_at"] = _ts(5)
            r1_dup_recv = await c.post("/decide", json=diff_recv_start)
            assert r1_dup_recv.status_code == 422 and r1_dup_recv.json() == {"error": "COMPILATION_FAILED"}
            # Different payload on seq 1 returns 409 PAYLOAD_MISMATCH
            diff_start = copy.deepcopy(bad_start)
            diff_start["config"]["hold_capacity_per_hour"] = 99
            r1_conflict = await c.post("/decide", json=diff_start)
            assert r1_conflict.status_code == 409 and r1_conflict.json() == {"error": "PAYLOAD_MISMATCH"}

            # Seq 2 transfer uses established accounts and submitted default (HOLD / MULE_ACTIVITY) with 0 rules
            tr2 = _valid_events("S-422")["TRANSFER"]
            r2 = await c.post("/decide", json=tr2)
            assert r2.status_code == 200
            body2 = r2.json()
            assert body2["decision"] == "HOLD"
            assert body2["reason_codes"] == ["MULE_ACTIVITY"]
            assert body2["matched_rules"] == []
            assert body2["facts"] == {}
            assert body2["balance_after"] == 99500

            # 3. Install a valid RULES_UPDATE at seq 3, then a failing RULES_UPDATE at seq 4 (retains seq 3 ruleset!)
            good_upd = {
                "session_id": "S-422", "seq": 3, "type": "RULES_UPDATE",
                "ts": _ts(20), "received_at": _ts(20),
                "rules": {
                    "version": "V-good",
                    "default": {"decision": "APPROVE", "reason": "NONE"},
                    "rules": [{
                        "id": "R-decline", "priority": 1, "enabled": True,
                        "text": "If the amount is at least 100 Taka, decline it as card testing, and don't check any further rules.",
                    }],
                },
            }
            assert (await c.post("/decide", json=good_upd)).status_code == 200

            bad_upd = {
                "session_id": "S-422", "seq": 4, "type": "RULES_UPDATE",
                "ts": _ts(30), "received_at": _ts(30),
                "rules": {
                    "version": "V-broken",
                    "default": {"decision": "APPROVE", "reason": "NONE"},
                    "rules": [{
                        "id": "R-broken", "priority": 1, "enabled": True,
                        "text": "Not valid English rule syntax at all",
                    }],
                },
            }
            r4 = await c.post("/decide", json=bad_upd)
            assert r4.status_code == 422 and r4.json() == {"error": "COMPILATION_FAILED"}
            assert (await c.post("/decide", json=bad_upd)).status_code == 422

            # Seq 5 transfer must still be evaluated under V-good (R-decline)
            tr5 = copy.deepcopy(tr2)
            tr5["seq"] = 5
            tr5["ts"] = _ts(40)
            tr5["received_at"] = _ts(40)
            r5 = await c.post("/decide", json=tr5)
            assert r5.status_code == 200
            assert r5.json()["decision"] == "DECLINE"
            assert r5.json()["matched_rules"] == ["R-decline"]

    asyncio.run(run())
