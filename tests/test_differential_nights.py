"""Differential fuzzing: 120 seeded nights comparing async messy HTTP delivery against a sequential oracle."""

from __future__ import annotations

import asyncio
import copy
import random
from typing import Any

from datetime import datetime, timedelta

import httpx

from nightwatch.api import create_app
from nightwatch.facts import BUILTINS, FEATURES
from .oracle_helpers import OUT, IN, event as make_oracle_event, expected_condition, fact_names, reference_fact


class SequentialOracle:
    """Independent reference model scanning raw history and integer balances event-by-event."""

    def __init__(self, config: dict[str, Any], compiled_specs: list[dict[str, Any]], default: dict[str, str]):
        self.posted = {row["account_id"]: row["balance"] for row in config["accounts"]}
        self.reserved = {row["account_id"]: 0 for row in config["accounts"]}
        self.frozen = {row["account_id"]: False for row in config["accounts"]}
        self.hold_cap = config["hold_capacity_per_hour"]
        self.holds_used: dict[str, int] = {}
        self.open_holds: dict[int, tuple[str, int, str | None]] = {}
        self.transfer_payees: dict[int, str] = {}
        self.confirmed_fraud: set[str] = set()
        self.history: list[dict[str, Any]] = []
        self.set_rules(compiled_specs, default)

    def set_rules(self, compiled_specs: list[dict[str, Any]], default: dict[str, str]) -> None:
        enabled = [r for r in compiled_specs if r["enabled"]]
        enabled.sort(key=lambda r: (r["priority"], r["id"]))
        self.rules = enabled
        self.default = dict(default)
        reads: dict[str, None] = {}
        for r in enabled:
            for f in fact_names(r["when"]):
                if f in BUILTINS or f in FEATURES:
                    reads[f] = None
        self.read_set = list(reads)

    def avail(self, acc: str) -> int:
        return self.posted[acc] - self.reserved[acc]

    def step(self, ev: dict[str, Any]) -> dict[str, Any]:
        kind = ev["type"]
        if kind == "SESSION_END":
            return {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        if kind == "ANALYST_VERDICT":
            ref = ev["ref_seq"]
            is_fraud = ev["verdict"] == "FRAUD"
            if ref in self.open_holds:
                sender, amt, dest = self.open_holds.pop(ref)
                self.reserved[sender] -= amt
                if not is_fraud:
                    self.posted[sender] -= amt
                    if dest is not None:
                        self.posted[dest] += amt
            if is_fraud and ref in self.transfer_payees:
                self.confirmed_fraud.add(self.transfer_payees[ref])
            self.history.append(ev)
            return {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        if kind not in OUT and kind not in IN:
            self.history.append(ev)
            return {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        acc = ev["account_id"]
        amt = ev["amount"]
        payee = ev["counterparty"]["account_id"] if kind == "TRANSFER" else None
        dest = payee if kind == "TRANSFER" and ev["rail"] == "INTERNAL" else None
        hour = ev["ts"][:13]

        if kind in IN:
            self.posted[acc] += amt
            self.history.append(ev)
            return {
                "decision": "APPROVE",
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
                "balance_after": self.avail(acc),
            }

        if self.frozen[acc]:
            if payee is not None:
                self.transfer_payees[ev["seq"]] = payee
            self.history.append(ev)
            return {
                "decision": "DECLINE",
                "reason_codes": ["ACCOUNT_FROZEN"],
                "matched_rules": [],
                "actions": [],
                "balance_after": self.avail(acc),
            }

        if self.avail(acc) < amt:
            if payee is not None:
                self.transfer_payees[ev["seq"]] = payee
            self.history.append(ev)
            return {
                "decision": "DECLINE",
                "reason_codes": ["INSUFFICIENT_FUNDS"],
                "matched_rules": [],
                "actions": [],
                "balance_after": self.avail(acc),
            }

        # Evaluate rules against pre-event state
        all_referenced = set(self.read_set)
        for r in self.rules:
            all_referenced.update(fact_names(r["when"]))
        snapshot = {
            name: (None if name.startswith("unknown:") else reference_fact(name, self.history, ev, self.avail(acc), self.confirmed_fraud))
            for name in all_referenced
        }
        facts_out = {name: snapshot[name] for name in self.read_set}

        matched: list[dict[str, Any]] = []
        for r in self.rules:
            if expected_condition(r["when"], snapshot):
                matched.append(r)
                if r["stop"]:
                    break

        if not matched:
            decision = self.default["decision"]
            reasons = [self.default["reason"]]
        else:
            rank = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}
            decision = max((r["then"]["decision"] for r in matched), key=rank.__getitem__)
            reasons = list(dict.fromkeys(
                r["then"]["reason"]
                for r in matched
                if r["then"]["decision"] == decision and r["then"]["reason"] != "NONE"
            )) or ["NONE"]
        if decision == "HOLD" and self.holds_used.get(hour, 0) >= self.hold_cap:
            decision = "APPROVE"
            reasons = ["HOLD_CAPACITY_EXCEEDED"]

        actions: list[dict[str, str]] = []
        if decision == "APPROVE":
            self.posted[acc] -= amt
            if dest is not None:
                self.posted[dest] += amt
        elif decision == "HOLD":
            self.reserved[acc] += amt
            self.holds_used[hour] = self.holds_used.get(hour, 0) + 1
            self.open_holds[ev["seq"]] = (acc, amt, dest)
        else:
            if any(r["then"]["decision"] == "DECLINE" and r["then"]["freeze"] for r in matched):
                self.frozen[acc] = True
                actions = [{"type": "FREEZE", "account_id": acc}]

        if payee is not None:
            self.transfer_payees[ev["seq"]] = payee
        self.history.append(ev)
        return {
            "decision": decision,
            "reason_codes": reasons,
            "matched_rules": [r["id"] for r in matched],
            "actions": actions,
            "balance_after": self.avail(acc),
            "facts": facts_out,
        }


RULE_POOL = [
    {
        "text": "If the customer has failed to log in 2 or more times in the 30 minutes before this event, hold it for the analysts as an account takeover, and keep checking the rest.",
        "when": {"fact": "f.failed_logins_30m", "op": "gte", "value": 2},
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "text": "Decline it as mule activity and freeze the account when analysts have confirmed this payee as fraudulent equals true. Once that matches, don't check any further rules.",
        "when": {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True},
        "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": True},
        "stop": True,
    },
    {
        "text": "If both it's a transfer to a payee this customer has never paid before and the amount is at least 4000 Taka, hold it for the analysts as a social engineering scam, and keep checking the rest.",
        "when": {"all": [
            {"fact": "counterparty.is_new", "op": "eq", "value": True},
            {"fact": "event.amount", "op": "gte", "value": 4000},
        ]},
        "then": {"decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
        "stop": False,
    },
    {
        "text": "If the number of earlier payments on this card for amounts of 100 Taka or less in the 10 minutes before this event is at least 1, and the amount is more than 1500 Taka, decline it as card testing, and don't check any further rules.",
        "when": {"all": [
            {"fact": "f.small_card_10m", "op": "gte", "value": 1},
            {"fact": "event.amount", "op": "gt", "value": 1500},
        ]},
        "then": {"decision": "DECLINE", "reason": "CARD_TESTING", "freeze": False},
        "stop": True,
    },
    {
        "text": "When either the total amount of outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from this account in the 30 minutes before this event, counting this event too if it qualifies, is at least 9000 Taka or the number of distinct MFS agents among cash-outs from this account in the 90 minutes before this event, counting this event too if it qualifies, is at least 2, hold it for the analysts as a dormant reactivation, and keep checking the rest.",
        "when": {"any": [
            {"fact": "f.out_sum_30m_inc", "op": "gte", "value": 9000},
            {"fact": "f.agents_90m", "op": "gte", "value": 2},
        ]},
        "then": {"decision": "HOLD", "reason": "DORMANT_REACTIVATION", "freeze": False},
        "stop": False,
    },
    {
        "text": "If the memo contains any of these, ignoring case: \"urgent\", \"জরুরি\", approve it with no fraud reason, and keep checking the rest.",
        "when": {"fact": "event.memo", "op": "contains_any", "value": ["urgent", "জরুরি"]},
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": False,
    },
]


def _pick_ruleset(rng: random.Random, version: str) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, str]]:
    default = rng.choice([
        {"decision": "APPROVE", "reason": "NONE"},
        {"decision": "HOLD", "reason": "CARD_TESTING"},
    ])
    chosen = rng.sample(RULE_POOL, k=rng.randint(2, 5))
    raw_rules = []
    oracle_rules = []
    for idx, item in enumerate(chosen):
        rid = f"R-{rng.choice(['A', 'B', 'C'])}-{idx}"
        prio = rng.choice([5, 10, 10, 20, 30])  # Includes deliberate priority ties!
        enabled = rng.random() < 0.8
        text = item["text"] if enabled else "DISABLED RULE UNCOMPILABLE TEXT SHOULD BE IGNORED"
        raw_rules.append({"id": rid, "priority": prio, "enabled": enabled, "text": text})
        oracle_rules.append({
            "id": rid, "priority": prio, "enabled": enabled,
            "when": item["when"], "then": item["then"], "stop": item["stop"],
        })
    return {"version": version, "default": default, "rules": raw_rules}, oracle_rules, default


def test_105_seeded_differential_nights_with_waves_duplicates_and_gaps():
    """Run 105 reproducible seeded nights concurrently across batches against the independent oracle."""
    async def run_one_night(client: httpx.AsyncClient, seed: int) -> None:
        rng = random.Random(seed)
        sid = f"diff-{seed}"
        accounts = [
            {"account_id": f"A-{i}", "customer_id": f"C-{i}", "balance": rng.randint(2000, 12000)}
            for i in range(3)
        ]
        raw_rs1, ora_rs1, def1 = _pick_ruleset(rng, "R-1")
        config = {
            "night_start": "2026-12-10T23:55:00+06:00",
            "night_end": "2026-12-11T05:00:00+06:00",
            "hold_capacity_per_hour": rng.choice([0, 1, 2, 5]),
            "gap_timeout_ms": 40,
            "accounts": accounts,
            "rules": raw_rs1,
        }
        oracle = SequentialOracle(config, ora_rs1, def1)

        start_ev = {
            "session_id": sid, "seq": 1, "type": "SESSION_START",
            "ts": "2026-12-10T23:55:00+06:00", "received_at": "2026-12-10T23:55:00+06:00",
            "config": config,
        }
        r_start = await client.post("/decide", json=start_ev)
        assert r_start.status_code == 200

        kinds = [
            "LOGIN", "SIM_SWAP", "TRANSFER", "TRANSFER", "MFS_CASHOUT",
            "CARD_TXN", "BILL_PAY", "SALARY_CREDIT", "REMITTANCE_IN",
            "BENEFICIARY_ADD", "PASSWORD_RESET", "DEVICE_CHANGE",
        ]
        n_steps = rng.randint(10, 16)
        dropped_seq = rng.randint(3, n_steps - 2) if seed % 5 == 0 else -1
        update_seq = n_steps // 2

        planned: list[tuple[int, dict[str, Any], tuple[list, dict] | None]] = []
        offset = 60
        recent_transfer_seqs: list[int] = []
        for seq in range(2, n_steps + 1):
            offset += rng.randint(5, 250)
            if seq == dropped_seq:
                continue
            if seq == update_seq:
                raw_rs2, ora_rs2, def2 = _pick_ruleset(rng, "R-2")
                ev = make_oracle_event("RULES_UPDATE", offset, 0, seq)
                ev["session_id"] = sid
                ev["rules"] = raw_rs2
                planned.append((seq, ev, (ora_rs2, def2)))
                continue
            if recent_transfer_seqs and rng.random() < 0.22:
                ev = make_oracle_event("ANALYST_VERDICT", offset, 0, seq)
                ev["session_id"] = sid
                ev["ref_seq"] = rng.choice(recent_transfer_seqs)
                ev["verdict"] = rng.choice(["FRAUD", "LEGIT"])
                planned.append((seq, ev, None))
                continue

            who = rng.randint(0, 2)
            kind = rng.choice(kinds)
            ev = make_oracle_event(kind, offset, who, seq)
            ev["session_id"] = sid
            if "amount" in ev:
                ev["amount"] = rng.choice([75, 100, 500, 1800, 4500, 6000])
            if kind == "LOGIN":
                ev["success"] = rng.choice([False, False, True])
            elif kind == "MFS_CASHOUT":
                ev["agent_id"] = f"AG-{rng.randint(0, 2)}"
            elif kind == "TRANSFER":
                recent_transfer_seqs.append(seq)
                if rng.random() < 0.45:
                    dest_idx = (who + 1) % 3
                    ev["rail"] = "INTERNAL"
                    ev["counterparty"]["account_id"] = f"A-{dest_idx}"
                else:
                    ev["rail"] = rng.choice(["NPSB", "BEFTN", "RTGS"])
                    ev["counterparty"]["account_id"] = rng.choice(["X-0", "X-1"])
                ev["counterparty"]["first_seen"] = None if rng.random() < 0.6 else "2026-12-01"
                ev["memo"] = rng.choice([None, "", " জরুরি payment ", "normal"])
            planned.append((seq, ev, None))

        end_ev = make_oracle_event("SESSION_END", offset + 30, 0, n_steps + 1)
        end_ev["session_id"] = sid
        planned.append((n_steps + 1, end_ev, None))

        # Compute sequential ground-truth expectations first
        expected_by_seq: dict[int, dict[str, Any]] = {}
        for seq, ev, rule_swap in planned:
            if rule_swap is not None:
                oracle.set_rules(rule_swap[0], rule_swap[1])
                expected_by_seq[seq] = {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
            else:
                expected_by_seq[seq] = oracle.step(ev)

        # Deliver in messy out-of-order waves of 2..4 items + injected duplicates!
        idx = 0
        while idx < len(planned):
            wave_size = min(rng.randint(1, 4), len(planned) - idx)
            wave = [planned[idx + k] for k in range(wave_size)]
            idx += wave_size
            deliveries = [(seq, ev) for seq, ev, _ in wave]
            if rng.random() < 0.45:
                dup_seq, orig_ev = rng.choice(deliveries)
                dup_ev = copy.deepcopy(orig_ev)
                if rng.random() < 0.7:
                    later = datetime.fromisoformat(dup_ev["received_at"]) + timedelta(seconds=rng.randint(1, 20))
                    dup_ev["received_at"] = later.isoformat()
                deliveries.append((dup_seq, dup_ev))
            rng.shuffle(deliveries)

            resps = await asyncio.gather(*(client.post("/decide", json=ev) for _, ev in deliveries))
            for (seq, _), resp in zip(deliveries, resps):
                assert resp.status_code == 200, (seed, seq, resp.status_code, resp.text)
                actual = resp.json()
                exp = expected_by_seq[seq]
                for key, exp_val in exp.items():
                    assert actual.get(key) == exp_val, (seed, seq, key, actual, exp)
                if "facts" not in exp:
                    assert "facts" not in actual, (seed, seq, actual)
                else:
                    assert list(actual["facts"].keys()) == list(exp["facts"].keys()), (seed, seq, actual["facts"], exp["facts"])
                if "balance_after" in exp:
                    assert isinstance(actual.get("explanation"), str) and actual["explanation"]

        # Verify ledger invariant on open holds and non-negative balances
        for acc_id in oracle.posted:
            assert oracle.avail(acc_id) >= 0
            held_for_acc = sum(amt for s_acc, amt, _ in oracle.open_holds.values() if s_acc == acc_id)
            assert oracle.reserved[acc_id] == held_for_acc

        if dropped_seq > 0:
            late = make_oracle_event("SIM_SWAP", 50, 0, dropped_seq)
            late["session_id"] = sid
            r_late = await client.post("/decide", json=late)
            assert r_late.status_code == 409 and r_late.json() == {"error": "STALE_SEQ"}

    async def driver():
        app = create_app()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://local") as client:
            # Run 105 nights in concurrent batches of 15 simultaneous nights!
            for batch_start in range(0, 105, 15):
                await asyncio.gather(*(run_one_night(client, 1000 + batch_start + i) for i in range(15)))

    asyncio.run(driver())
