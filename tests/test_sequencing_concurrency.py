"""Adversarial tests for sequencing, gaps, duplicates, cancellation safety, and rush-hour isolation."""

from __future__ import annotations

import asyncio
import copy
import random

import httpx

from nightwatch.api import create_app
from nightwatch.sequencing import SessionRegistry
from .test_night0_and_api import _customer, _start_event, _ts


def _transfer(session_id: str, seq: int, sender: str = "A-1", amount: int = 100, *, dest: str = "X-ext", rail: str = "NPSB") -> dict:
    return {
        "session_id": session_id,
        "seq": seq,
        "type": "TRANSFER",
        "ts": _ts(seq * 2),
        "received_at": _ts(seq * 2 + 1),
        "customer": _customer(sender.replace("A-", "C-")),
        "account_id": sender,
        "amount": amount,
        "rail": rail,
        "device_id": "D-1",
        "geo": "Dhaka",
        "counterparty": {"account_id": dest, "bank": "Bank", "name": "Payee", "first_seen": None},
    }


def test_thirty_concurrent_out_of_order_debits_with_duplicates_preserve_exact_balance():
    """Rush hour: 30 withdrawals of 100 against a 1000 balance arrive concurrently out of order with duplicates."""
    async def run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            start = _start_event(
                "S-rush",
                rule_text="If the amount is more than 999999 Taka, hold it as mule activity, and keep checking the rest.",
                accounts=[
                    {"account_id": "A-1", "customer_id": "C-1", "balance": 1000},
                    {"account_id": "A-2", "customer_id": "C-2", "balance": 0},
                ],
            )
            assert (await c.post("/decide", json=start)).status_code == 200

            events = [
                _transfer("S-rush", seq, "A-1", 100, dest="A-2", rail="INTERNAL")
                for seq in range(2, 32)
            ]
            # Create shuffled delivery list including concurrent duplicate copies of half the requests
            deliveries = [(ev["seq"], ev) for ev in events] + [(ev["seq"], copy.deepcopy(ev)) for ev in events[::2]]
            rng = random.Random(20261210)
            rng.shuffle(deliveries)

            responses = await asyncio.gather(*(c.post("/decide", json=ev) for _, ev in deliveries))

            by_seq: dict[int, list[dict]] = {}
            for (seq, _), resp in zip(deliveries, responses):
                assert resp.status_code == 200
                by_seq.setdefault(seq, []).append(resp.json())

            # First 10 sequences (seq 2..11) MUST be approved with decreasing balances 900..0;
            # sequences 12..31 MUST be declined for INSUFFICIENT_FUNDS with balance_after == 0.
            for seq in range(2, 32):
                bodies = by_seq[seq]
                # Duplicates must get byte-identical JSON objects
                for b in bodies[1:]:
                    assert b == bodies[0]
                body = bodies[0]
                if seq <= 11:
                    expected_after = 1000 - (seq - 1) * 100
                    assert body["decision"] == "APPROVE"
                    assert body["balance_after"] == expected_after
                else:
                    assert body["decision"] == "DECLINE"
                    assert body["reason_codes"] == ["INSUFFICIENT_FUNDS"]
                    assert body["balance_after"] == 0
                    assert "facts" not in body

            # Conservation check: A-2 received exactly 1000 Taka
            check_a2 = _transfer("S-rush", 32, "A-2", 1000)
            res_a2 = await c.post("/decide", json=check_a2)
            assert res_a2.status_code == 200
            assert res_a2.json()["decision"] == "APPROVE"
            assert res_a2.json()["balance_after"] == 0

    asyncio.run(run())


def test_gap_timeout_partial_fill_multi_hole_skip_and_late_stale_seq():
    """Verify gap expiry, single-wait multi-hole skipping, and 409 STALE_SEQ on late arrivals."""
    async def run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            start = _start_event(
                "S-gap",
                gap_timeout_ms=120,
                accounts=[{"account_id": "A-1", "customer_id": "C-1", "balance": 1000}],
            )
            assert (await c.post("/decide", json=start)).status_code == 200

            # Missing seq 2, 3, and 5; send seq 6 at t=0 and seq 4 at t=30ms
            ev4 = _transfer("S-gap", 4, amount=100)
            ev6 = _transfer("S-gap", 6, amount=150)
            t0 = asyncio.get_running_loop().time()
            task6 = asyncio.create_task(c.post("/decide", json=ev6))
            await asyncio.sleep(0.03)
            task4 = asyncio.create_task(c.post("/decide", json=ev4))

            r4, r6 = await asyncio.gather(task4, task6)
            elapsed = asyncio.get_running_loop().time() - t0
            # Must wait at least ~0.12s once, and NOT two separate 0.12s waits!
            assert 0.11 <= elapsed < 0.23, f"Unexpected multi-hole wait elapsed={elapsed:.3f}s"
            assert r4.status_code == 200 and r4.json()["balance_after"] == 900
            assert r6.status_code == 200 and r6.json()["balance_after"] == 750

            # Late arrivals for skipped seq 2, 3, 5 must all return 409 STALE_SEQ
            for skipped in (2, 3, 5):
                late = _transfer("S-gap", skipped, amount=50)
                r_late = await c.post("/decide", json=late)
                assert r_late.status_code == 409 and r_late.json() == {"error": "STALE_SEQ"}

            # Pending conflict and post-end behaviors
            end = {"session_id": "S-gap", "seq": 7, "type": "SESSION_END", "ts": _ts(90), "received_at": _ts(90)}
            assert (await c.post("/decide", json=end)).status_code == 200

            # Replay after SESSION_END returns exact cached response; skipped still returns STALE_SEQ; > end returns 400
            assert (await c.post("/decide", json=ev6)).json() == r6.json()
            assert (await c.post("/decide", json=_transfer("S-gap", 3))).status_code == 409
            beyond = _transfer("S-gap", 8)
            r_beyond = await c.post("/decide", json=beyond)
            assert r_beyond.status_code == 400 and r_beyond.json() == {"error": "INVALID_FIELD"}

    asyncio.run(run())


def test_cancelled_client_does_not_abort_admitted_commit_or_other_waiters():
    """Disconnecting an HTTP waiter must not cancel the session processor, duplicate waiter, or receipt."""
    async def run():
        reg = SessionRegistry()
        await reg.handle_raw(
            httpx.Request("POST", "http://local/decide", json=_start_event("S-cancel", gap_timeout_ms=80)).content
        )

        ev3 = _transfer("S-cancel", 3, amount=200)
        raw3 = httpx.Request("POST", "http://local/decide", json=ev3).content

        # Client A sends seq 3 (buffered waiting for seq 2) and then disconnects (cancels)!
        client_a = asyncio.create_task(reg.handle_raw(raw3))
        await asyncio.sleep(0.02)
        client_b = asyncio.create_task(reg.handle_raw(raw3))  # Duplicate waiter attached to same future
        await asyncio.sleep(0.01)
        client_a.cancel()
        try:
            await client_a
        except asyncio.CancelledError:
            pass

        # Client B and the session processor must survive Client A's cancellation after gap expiry!
        status_b, body_b = await client_b
        assert status_b == 200 and body_b["balance_after"] == 99800

        # A third retry of seq 3 gets the committed receipt with zero extra debit
        status_c, body_c = await reg.handle_raw(raw3)
        assert status_c == 200 and body_c == body_b

    asyncio.run(run())


def test_concurrent_sessions_with_identical_ids_are_completely_isolated():
    """10 concurrent nights reusing A-1, C-1, X-99, and R-1 must not leak balances, freezes, or fraud flags."""
    async def run():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as c:
            async def run_night(idx: int):
                sid = f"night-{idx}"
                freeze_text = (
                    "If analysts have confirmed this payee as fraudulent equals true, "
                    "decline it as mule activity, freeze the account, and don't check any further rules."
                    if idx % 2 == 0
                    else "If the amount is at least 999999 Taka, hold it as card testing, and keep checking the rest."
                )
                s = _start_event(sid, rule_text=freeze_text, accounts=[
                    {"account_id": "A-1", "customer_id": "C-1", "balance": 1000 * (idx + 1)}
                ])
                assert (await c.post("/decide", json=s)).status_code == 200
                t1 = _transfer(sid, 2, "A-1", 100, dest="X-99")
                r1 = await c.post("/decide", json=t1)
                assert r1.json()["balance_after"] == 1000 * (idx + 1) - 100

                if idx % 2 == 0:
                    verdict = {
                        "session_id": sid, "seq": 3, "type": "ANALYST_VERDICT",
                        "ts": _ts(20), "received_at": _ts(20), "ref_seq": 2, "verdict": "FRAUD",
                    }
                    assert (await c.post("/decide", json=verdict)).status_code == 200
                    t2 = _transfer(sid, 4, "A-1", 50, dest="X-99")
                    r2 = await c.post("/decide", json=t2)
                    assert r2.json()["decision"] == "DECLINE"
                    assert r2.json()["actions"] == [{"type": "FREEZE", "account_id": "A-1"}]
                else:
                    t2 = _transfer(sid, 3, "A-1", 50, dest="X-99")
                    r2 = await c.post("/decide", json=t2)
                    assert r2.json()["decision"] == "APPROVE"
                    assert r2.json()["balance_after"] == 1000 * (idx + 1) - 150

            await asyncio.gather(*(run_night(i) for i in range(10)))

    asyncio.run(run())
