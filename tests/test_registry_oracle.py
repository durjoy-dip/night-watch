"""Per-key behavioral checks independent of the production registry and its indexes."""

import pytest

from nightwatch.facts import BUILTINS, EVENT_FIELDS, FEATURES, History

from .oracle_helpers import BIG, MEASURES, assign, event, exact, path, scan


EVENT_CASES = {
    "type": ("CARD_TXN", "CARD_TXN"),
    "amount": ("BILL_PAY", BIG),
    "account_id": ("REMITTANCE_IN", "A-2"),
    "customer.id": ("LOGIN", "C-2"),
    "customer.segment": ("SIM_SWAP", "BUSINESS"),
    "customer.age_band": ("DEVICE_CHANGE", "36-45"),
    "customer.account_age_days": ("SIM_SWAP", 237),
    "customer.last_active_days": ("LOGIN", 17),
    "customer.avg_monthly_out": ("BILL_PAY", 313),
    "customer.home_geo": ("TRANSFER", "বগুড়া"),
    "geo": ("MFS_CASHOUT", "বগুড়া"),
    "device_id": ("PASSWORD_RESET", "device-2"),
    "rail": ("TRANSFER", "RTGS"),
    "memo": ("TRANSFER", " নোট  "),
    "counterparty.account_id": ("TRANSFER", "X-2"),
    "counterparty.bank": ("TRANSFER", "Other and Co"),
    "counterparty.name": ("TRANSFER", "কে "),
    "counterparty.first_seen": ("TRANSFER", "2026-12-09"),
    "agent_id": ("MFS_CASHOUT", "agent-2"),
    "card_id": ("CARD_TXN", "card-2"),
    "merchant.id": ("CARD_TXN", "M-39"),
    "merchant.category": ("CARD_TXN", "Other"),
    "merchant.country": ("CARD_TXN", "BD"),
    "entry_mode": ("CARD_TXN", "POS"),
    "biller_category": ("BILL_PAY", " পানি "),
    "source": ("SALARY_CREDIT", "Wage source"),
    "source_country": ("REMITTANCE_IN", "AE"),
    "success": ("LOGIN", False),
    "old_device_id": ("DEVICE_CHANGE", "old-2"),
    "new_device_id": ("DEVICE_CHANGE", "new-2"),
    "method": ("PASSWORD_RESET", "free text"),
    "beneficiary.account_id": ("BENEFICIARY_ADD", "X-2"),
    "beneficiary.bank": ("BENEFICIARY_ADD", "AddBank"),
    "beneficiary.name": ("BENEFICIARY_ADD", "saved"),
    "ref_seq": ("ANALYST_VERDICT", 113),
    "verdict": ("ANALYST_VERDICT", "FRAUD"),
}

BUILTIN_CASES = {
    "account.balance": BIG + 999,
    "txn.hour": 0,
    "txn.geo_is_home": True,
    "txn.amount_pct_of_monthly_avg": (BIG * 100) // 313,
    "counterparty.is_new": False,
    "counterparty.first_seen_days": 2,
    "counterparty.confirmed_fraud": True,
    "counterparty.mins_since_beneficiary_add": 2,
}


def test_catalog_matches_independent_publication_transcription():
    assert len(EVENT_CASES) == 36
    assert len(BUILTIN_CASES) == 8
    assert len(MEASURES) == 49
    assert set(EVENT_FIELDS) == {"event." + name for name in EVENT_CASES}
    assert set(BUILTINS) == set(BUILTIN_CASES)
    assert set(FEATURES) == set(MEASURES)


@pytest.mark.parametrize("name", EVENT_CASES)
def test_published_event_field(name):
    history = History()
    kind, expected = EVENT_CASES[name]
    current = event(kind, 0, 2)
    key = "event." + name
    exact(history.resolve(key, current), expected)
    if name != "type":
        exact(history.resolve(key, event("SESSION_END", 0)), None)


@pytest.mark.parametrize("name,expected", BUILTIN_CASES.items())
def test_published_builtin(name, expected):
    history = History()
    old = event("BENEFICIARY_ADD", -1000, 2, 1)
    right_pair = event("BENEFICIARY_ADD", -125, 2, 2)
    wrong_customer = event("BENEFICIARY_ADD", -55, 1, 3)
    wrong_customer["beneficiary"]["account_id"] = "X-2"
    wrong_payee = event("BENEFICIARY_ADD", -15, 2, 4)
    wrong_payee["beneficiary"]["account_id"] = "X-other"
    for item in (old, right_pair, wrong_customer, wrong_payee):
        history.add(item)
    current = event("TRANSFER", 0, 2, 5)
    exact(history.resolve(name, current, BIG + 999, {"X-2"}), expected)
    exact(history.resolve(name, event("SALARY_CREDIT", 0, 2), 123, {"X-2"}), None)
    if name.startswith("counterparty."):
        exact(history.resolve(name, event("BILL_PAY", 0, 2), 123, {"X-2"}), None)


def test_builtin_boundaries_and_exact_values():
    history = History()
    current = event("TRANSFER", 0)
    current["counterparty"]["first_seen"] = None
    current["customer"]["avg_monthly_out"] = 0
    current["geo"] = current["customer"]["home_geo"] + " "
    current["amount"] = 2**75 + 11
    exact(history.resolve("txn.geo_is_home", current), False)
    exact(history.resolve("txn.geo_is_home", event("CARD_TXN", 0)), None)
    exact(history.resolve("txn.amount_pct_of_monthly_avg", current), (2**75 + 11) * 100)
    exact(history.resolve("counterparty.is_new", current), True)
    exact(history.resolve("counterparty.first_seen_days", current), None)
    exact(history.resolve("counterparty.confirmed_fraud", current), False)
    exact(history.resolve("counterparty.mins_since_beneficiary_add", current), None)
    exact(history.resolve("txn.hour", event("TRANSFER", -18)), 23)
    before_midnight = event("TRANSFER", -30)
    before_midnight["counterparty"]["first_seen"] = "2026-12-10"
    history.add(before_midnight)
    exact(history.resolve("counterparty.is_new", current), True)
    current["counterparty"]["first_seen"] = "2026-12-10"
    exact(history.resolve("counterparty.first_seen_days", current), 1)


def representative(name, kind, seconds, variant):
    spec = MEASURES[name]
    item = event(kind, seconds)
    if "amount" in item:
        item["amount"] = 100 + variant
    if spec.operation in ("max", "sum") and "amount" in item:
        item["amount"] = 113 * variant + 1
    if spec.condition == "big":
        item["amount"] = 10000
    if spec.condition == "small":
        item["amount"] = 100
    if spec.condition == "succeeded":
        item["success"] = True
    if spec.condition == "new_payee":
        item["counterparty"]["first_seen"] = None
    if spec.operation == "distinct":
        assign(item, spec.field, f"distinct-{variant}")
    return item


def money_probe(name):
    spec = MEASURES[name]
    kind = "CARD_TXN" if spec.key == "card_id" else "TRANSFER"
    if name == "f.agents_90m":
        kind = "MFS_CASHOUT"
    item = event(kind, 0)
    if "amount" in item:
        item["amount"] = 4321
    return item


def check_history(name, records, current):
    history = History()
    for seq, item in enumerate(records, 1):
        item["seq"] = seq
        history.add(item)
    current["seq"] = len(records) + 1
    observed = history.resolve(name, current)
    expected = scan(name, records, current)
    exact(observed, expected)
    return expected


@pytest.mark.parametrize("name", MEASURES)
def test_feature_history_and_group_keys(name):
    spec = MEASURES[name]
    current = money_probe(name)
    baseline = check_history(name, [], current)

    records = []
    for i, kind in enumerate(spec.types):
        right = representative(name, kind, -181 + i, i + 1)
        records.append(right)
        if path(right, spec.key) is None:
            # The standard MFS cash-out has no device. A LOGIN normally has no amount.
            continue
    wrong_group = representative(name, spec.types[0], -179, 7)
    assign(wrong_group, spec.key, "independent-other-key")
    exact(check_history(name, [wrong_group], current), baseline)

    later = representative(name, spec.types[0], -61, 4)
    if spec.operation == "distinct":
        assign(later, spec.field, path(records[0], spec.field))
    records += [later, wrong_group]
    records.sort(key=lambda item: item["ts"])
    check_history(name, records, current)
    missing_key = event("SESSION_END", 5)
    exact(check_history(name, records, missing_key), None)


@pytest.mark.parametrize("name", [k for k, spec in MEASURES.items() if spec.minutes is not None])
def test_window_lower_boundary_and_current_event(name):
    spec = MEASURES[name]
    current = money_probe(name)
    source = spec.types[0]
    left = -(spec.minutes * 60)
    outside = representative(name, source, left - 1, 19)
    edge = representative(name, source, left, 18)
    inside = representative(name, source, left + 1, 17)
    relevant_inside = representative(name, source, -1, 16)
    if spec.operation == "max":
        edge["amount"] = current["amount"] + 900
        outside["amount"] = edge["amount"] + 900
    empty = check_history(name, [], current)
    if spec.include_current:
        exact(empty, 1 if spec.operation == "distinct" else current["amount"])
    else:
        exact(empty, None if spec.operation == "max" else 0)
    exact(check_history(name, [outside], current), empty)
    edge_expected = check_history(name, [outside, edge], current)
    assert edge_expected != empty
    check_history(name, [outside, edge, inside, relevant_inside], current)


@pytest.mark.parametrize("name", [k for k, spec in MEASURES.items() if spec.condition])
def test_each_filtered_feature_excludes_near_misses(name):
    spec = MEASURES[name]
    current = money_probe(name)
    hit = representative(name, spec.types[0], -62, 3)
    miss = representative(name, spec.types[0], -13, 9)
    if spec.condition == "big":
        miss["amount"] = 9999
    elif spec.condition == "small":
        miss["amount"] = 101
    elif spec.condition == "failed":
        miss["success"] = True
    elif spec.condition == "succeeded":
        miss["success"] = False
    elif spec.condition == "new_payee":
        miss["counterparty"]["first_seen"] = "2026-12-09"
    exact(check_history(name, [miss], current), check_history(name, [], current))
    check_history(name, [hit, miss], current)


@pytest.mark.parametrize("name", ["f.last_memo", "f.last_out_memo"])
def test_latest_memo_does_not_step_back_to_an_older_value(name):
    current = event("TRANSFER", 0)
    first = event("TRANSFER", -500)
    recent = event("MFS_CASHOUT" if name == "f.last_out_memo" else "TRANSFER", -295)
    del recent["memo"]
    exact(check_history(name, [first, recent], current), None)
    recent["memo"] = ""
    exact(check_history(name, [first, recent], current), "")
