from datetime import datetime, timedelta, timezone

import pytest

from nightwatch.facts import History, INCOMING, OUTGOING
from nightwatch.ledger import Account, Bank, ack
from nightwatch.rules import Rule, Ruleset


START = datetime(2026, 12, 10, 22, tzinfo=timezone(timedelta(hours=6)))


def event(seq, kind="TRANSFER", sender="A-1", amount=10, at=None, **fields):
    ts = (START + timedelta(seconds=seq if at is None else at)).isoformat()
    customer = {"id": sender.replace("A-", "C-"), "segment": "GENERAL", "age_band": "26-35",
                "avg_monthly_out": 123, "home_geo": "Dhaka", "last_active_days": 1,
                "account_age_days": 30}
    record = dict(seq=seq, type=kind, session_id="test-bank", ts=ts, received_at=ts)
    if kind not in {"ANALYST_VERDICT", "SESSION_END", "RULES_UPDATE", "SESSION_START"}:
        record["customer"] = customer
    if kind in OUTGOING | INCOMING:
        record.update(account_id=sender, amount=amount)
    if kind == "TRANSFER":
        record.update(rail="NPSB", device_id="D-1", geo="Dhaka",
                      counterparty={"account_id": "X-ext", "bank": "Other", "name": "Payee",
                                    "first_seen": None})
    if kind == "MFS_CASHOUT":
        record.update(agent_id="M-1", geo="Dhaka")
    if kind == "CARD_TXN":
        record.update(card_id="card", merchant={"id": "m", "category": "CAT", "country": "BD"},
                      entry_mode="ONLINE")
    if kind == "BILL_PAY":
        record.update(biller_category="UTILITIES")
    if kind == "LOGIN":
        record.update(device_id="D-1", geo="Dhaka", success=True)
    record.update(fields)
    return record


def internal(seq, sender="A-1", dest="A-2", **kwargs):
    req = event(seq, sender=sender, **kwargs)
    req["rail"] = "INTERNAL"
    req["counterparty"]["account_id"] = dest
    return req


def bank(cap=10, balance=100):
    return Bank({"hold_capacity_per_hour": cap, "accounts": [
        {"account_id": name, "customer_id": name.replace("A-", "C-"), "balance": balance}
        for name in ["A-1", "A-2", "A-3"]
    ]})


def always(decision, reason="NONE", freeze=False, reads=()):
    return Ruleset({"decision": "APPROVE", "reason": "NONE"}, (
        Rule("any-id-π", {"all": []}, {"decision": decision, "reason": reason, "freeze": freeze}, False),
    ), tuple(reads))


APPROVE = Ruleset({"decision": "APPROVE", "reason": "NONE"}, (), ())
HOLD = always("HOLD", "MULE_ACTIVITY", reads=("account.balance",))
FREEZE = always("DECLINE", "CARD_TESTING", freeze=True)


def test_internal_capture_credits_exactly_once_and_confirmations_ignore_hold_state():
    b = bank()
    first = b.apply(internal(2, amount=65), HOLD)
    assert first["facts"] == {"account.balance": 100}
    assert first["balance_after"] == 35
    assert b.accounts["A-1"] == Account(100, 65)
    assert b.accounts["A-2"].available == 100
    assert b.apply(event(3, "ANALYST_VERDICT", ref_seq=2, verdict="LEGIT"), APPROVE) == ack()
    assert b.accounts["A-1"] == Account(35)
    assert b.accounts["A-2"] == Account(165)
    assert b.open_holds == {}
    b.apply(event(4, "ANALYST_VERDICT", ref_seq=2, verdict="LEGIT"), APPROVE)
    b.apply(event(5, "ANALYST_VERDICT", ref_seq=2, verdict="FRAUD"), APPROVE)
    assert b.accounts["A-1"].available == 35
    assert b.accounts["A-2"].available == 165
    assert sum(a.posted for a in b.accounts.values()) == 300
    output = b.apply(internal(6, sender="A-3"), always("APPROVE", reads=("counterparty.confirmed_fraud",)))
    assert output["facts"] == {"counterparty.confirmed_fraud": True}
    assert b.accounts["A-2"].posted == 175
    assert first["decision"] == "HOLD" and first["balance_after"] == 35


def test_fraud_releases_reservation_and_does_not_return_hourly_capacity():
    b = bank(cap=1)
    b.apply(internal(2, amount=90), HOLD)
    b.apply(event(3, "ANALYST_VERDICT", ref_seq=2, verdict="FRAUD"), APPROVE)
    assert b.accounts["A-1"] == Account(100) and b.accounts["A-2"] == Account(100)
    b.apply(event(4, "ANALYST_VERDICT", ref_seq=2, verdict="FRAUD"), APPROVE)
    second = b.apply(internal(5, sender="A-3", amount=40), HOLD)
    assert second["decision"] == "APPROVE"
    assert second["reason_codes"] == ["HOLD_CAPACITY_EXCEEDED"]
    assert second["actions"] == []
    assert second["matched_rules"] == ["any-id-π"]
    assert second["facts"] == {"account.balance": 100}
    assert b.accounts["A-2"] == Account(140)
    assert sum(b.holds_used.values()) == 1 and not b.open_holds
    assert b.apply(event(6, at=7200, amount=20), HOLD)["decision"] == "HOLD"
    assert b.accounts["A-1"] == Account(100, 20)
    assert b.apply(event(7, at=86400, amount=10), HOLD)["decision"] == "HOLD"
    assert sum(b.holds_used.values()) == 3
    assert b.accounts["A-1"].reserved == sum(h.amount for h in b.open_holds.values())


@pytest.mark.parametrize("decision", [APPROVE, FREEZE, HOLD], ids=["approved", "declined", "held"])
def test_fraud_confirmation_on_every_transfer_decision(decision):
    b = bank()
    b.apply(event(2, "ANALYST_VERDICT", ref_seq=3, verdict="FRAUD"), APPROVE)
    assert not b.confirmed_fraud
    b.apply(event(3), decision)
    assert not b.confirmed_fraud
    b.apply(event(4, "ANALYST_VERDICT", ref_seq=3, verdict="FRAUD"), APPROVE)
    assert b.confirmed_fraud == {"X-ext"}
    rows = b.apply(event(6, sender="A-3"), always("DECLINE", reads=("counterparty.confirmed_fraud",)))
    assert rows["facts"]["counterparty.confirmed_fraud"] is True


def test_freeze_precedes_funds_and_credit_into_frozen_account_preserves_freeze():
    b = bank()
    freezing = b.apply(event(1), FREEZE)
    assert freezing["actions"] == [{"type": "FREEZE", "account_id": "A-1"}]
    for seq, (kind, fields) in enumerate([("SALARY_CREDIT", {"source": "employer"}),
                                          ("REMITTANCE_IN", {"source_country": "NZ"})], start=2):
        credit = b.apply(event(seq, kind, amount=200, **fields), FREEZE)
        assert credit["decision"] == "APPROVE"
        assert credit["reason_codes"] == ["NONE"] and credit["actions"] == []
        assert credit["matched_rules"] == [] and "facts" not in credit
    decline = b.apply(event(4, amount=1_000), HOLD)
    assert decline["decision"] == "DECLINE" and decline["reason_codes"] == ["ACCOUNT_FROZEN"]
    assert decline["balance_after"] == 500 and decline["actions"] == []
    assert decline["matched_rules"] == [] and "facts" not in decline
    assert b.accounts["A-1"].frozen
    assert b.history.resolve("f.out_count_10m", event(5)) == 2
    assert b.history.resolve("f.tr_max_60m", event(5)) == 1_000
    b.apply(internal(6, sender="A-2", dest="A-1", amount=25), HOLD)
    b.apply(event(7, "ANALYST_VERDICT", ref_seq=6, verdict="LEGIT"), APPROVE)
    assert b.accounts["A-1"] == Account(525, frozen=True)


@pytest.mark.parametrize("kind", sorted(OUTGOING))
def test_exact_funds_and_insufficient_declines_preserve_history(kind):
    b = bank(cap=0)
    first = b.apply(event(1, kind, amount=100), HOLD)
    assert first["decision"] == "APPROVE" and first["balance_after"] == 0
    denied = b.apply(event(2, kind, amount=1), FREEZE)
    assert denied["decision"] == "DECLINE" and denied["reason_codes"] == ["INSUFFICIENT_FUNDS"]
    assert denied["matched_rules"] == [] and denied["actions"] == [] and "facts" not in denied
    assert b.history.resolve("f.out_sum_30m", event(3)) == 101
    assert not b.accounts["A-1"].frozen


def test_internal_transfer_conservation_and_noop_verdict_references():
    b = bank()
    paid = b.apply(internal(2, amount=100), APPROVE)
    assert paid["balance_after"] == 0
    assert b.accounts["A-2"] == Account(200)
    b.apply(event(3, "LOGIN"), APPROVE)
    for seq, ref in [(4, 1), (5, 2), (6, 3), (7, 98)]:
        assert b.apply(event(seq, "ANALYST_VERDICT", ref_seq=ref, verdict="LEGIT"), APPROVE) == ack()
    assert b.accounts["A-1"] == Account(0) and b.accounts["A-2"] == Account(200)


def test_predecision_balance_zero_average_exact_integer_and_calendar_days():
    enormous = 2**82 + 37
    b = bank(balance=enormous)
    transaction = internal(2, amount=enormous, at=7201)
    transaction["customer"]["avg_monthly_out"] = 0
    transaction["counterparty"]["first_seen"] = "2026-12-10"
    names = ("txn.amount_pct_of_monthly_avg", "txn.hour", "counterparty.first_seen_days",
             "counterparty.is_new", "account.balance")
    result = b.apply(transaction, always("APPROVE", reads=names))
    assert result["facts"] == dict(zip(names, [enormous * 100, 0, 1, False, enormous]))
    assert result["balance_after"] == 0 and b.accounts["A-2"].posted == 2 * enormous


def test_beneficiary_age_uses_both_customer_and_payee():
    h = History()
    def add(seq, sender, payee):
        h.add(event(seq, "BENEFICIARY_ADD", sender=sender,
                    beneficiary={"account_id": payee, "bank": "B", "name": "Person"}))
    add(1, "A-1", "X-ext")
    add(2, "A-2", "X-ext")
    add(59, "A-1", "X-wrong")
    assert h.resolve("counterparty.mins_since_beneficiary_add", event(61)) == 1
    assert h.resolve("counterparty.mins_since_beneficiary_add", event(61, sender="A-2")) == 0
    assert h.resolve("counterparty.mins_since_beneficiary_add", event(61, sender="A-3")) is None
    assert h.resolve("counterparty.mins_since_beneficiary_add", event(61, "CARD_TXN")) is None


def test_optional_memos_preserve_empty_latest_value_and_missing():
    h = History()
    h.add(event(1, memo="older"))
    h.add(event(2, memo=""))
    assert h.resolve("f.last_memo", event(3)) == ""
    h.add(event(3, "MFS_CASHOUT", memo="বাংলা"))
    assert h.resolve("f.last_out_memo", event(4)) == "বাংলা"
    assert h.resolve("f.last_memo", event(4)) == ""
    h.add(event(4))
    assert h.resolve("f.last_out_memo", event(5)) is None
    assert h.resolve("f.last_memo", event(5)) is None
    assert h.resolve("event.memo", event(5, memo="")) == ""
    assert h.resolve("event.bank_risk", event(5, bank_risk=1)) is None


def test_windows_include_left_edge_and_only_published_current_events():
    h = History()
    h.add(event(1, at=0, amount=999))
    h.add(event(2, at=1, amount=100))
    h.add(event(3, at=450, amount=5))
    q = event(4, at=601, amount=2)
    assert h.resolve("f.out_count_10m", q) == 2
    assert h.resolve("f.out_sum_30m", q) == 1104
    assert h.resolve("f.out_sum_30m_inc", q) == 1106
    assert h.resolve("f.payers_60m", event(5, sender="A-3")) == 1
    assert h.resolve("f.senders_to_cp_60m", event(5, sender="A-3")) == 2
    assert h.resolve("f.card_cnt_5m", q) is None
    assert h.resolve("f.cashouts_10m", q) == 0
    assert h.resolve("f.cash_max_45m", q) is None
    assert h.resolve("f.out_count_17m", q) is None


def test_intrinsic_filter_boundaries_and_distinct_typed_values():
    h = History()
    for seq, amount in enumerate((99, 100, 101), start=1):
        h.add(event(seq, "CARD_TXN", amount=amount))
    for seq, amount in enumerate((9999, 10_000, 10_001), start=4):
        h.add(event(seq, amount=amount))
    h.add(event(7, "MFS_CASHOUT", amount=20_000))
    h.add(event(8, "LOGIN", success=False))
    h.add(event(9, "LOGIN", success=True))
    assert h.resolve("f.small_card_10m", event(10, "CARD_TXN")) == 2
    assert h.resolve("f.card_max_120m", event(10, "CARD_TXN", amount=200)) == 200
    assert h.resolve("f.card_max_30m", event(10, "CARD_TXN", amount=200)) == 101
    assert h.resolve("f.dev_big_60m", event(10)) == 2
    assert h.resolve("f.cust_amt_60m", event(10)) == 30_000
    assert h.resolve("f.mins_since_login", event(69)) == 1
    assert h.resolve("f.mins_since_fail", event(68)) == 1
    # Grouping and distinct values must preserve the JSON type even on extra fields.
    h.add(event(10, "MFS_CASHOUT", agent_id=False))
    h.add(event(11, "MFS_CASHOUT", agent_id=0))
    assert h.resolve("f.agents_90m", event(12, "MFS_CASHOUT", agent_id=True)) == 4


def test_unsuccessful_decision_calculation_publishes_no_ledger_or_history_change(monkeypatch):
    import nightwatch.ledger as ledger
    b = bank()
    def failed(*_):
        raise RuntimeError("simulated evaluation failure")
    with monkeypatch.context() as m:
        m.setattr(ledger, "evaluate_rules", failed)
        with pytest.raises(RuntimeError):
            b.apply(internal(1), HOLD)
    assert b.accounts == {name: Account(100) for name in ("A-1", "A-2", "A-3")}
    assert not b.open_holds and not b.holds_used and not b.transfer_payees
    assert b.history.resolve("f.out_count_10m", event(2)) == 0
    assert b.apply(internal(1), HOLD)["balance_after"] == 90
