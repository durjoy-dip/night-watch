"""English cases authored from the published vocabulary before testing the parser."""

import json

import pytest

from nightwatch.compiler import compile_text


def leaf(fact, op, value):
    return {"fact": fact, "op": op, "value": value}


def normalize(node):
    """Ignore associative grouping and child order, while preserving every typed leaf."""
    if "fact" in node:
        return (
            "leaf",
            node["fact"],
            node["op"],
            json.dumps(None if node["op"] == "is_missing" else node.get("value"), ensure_ascii=False),
        )
    if "not" in node:
        return ("not", normalize(node["not"]))
    group, children = next(iter(node.items()))
    items = []
    for child in children:
        item = normalize(child)
        if item[0] == group:
            items.extend(item[1])
        else:
            items.append(item)
    return group, tuple(sorted(items))


EVENT_WORDS = {
    "type": ('the type of this event is a card payment', "CARD_TXN"),
    "amount": ('the amount of this payment equals 9007199254740995 Taka', 9007199254740995),
    "account_id": ('the customer’s own account is "A-617"', "A-617"),
    "customer.id": ('the identifier of the customer equals "C-619"', "C-619"),
    "customer.segment": ('the customer is in the business segment', "BUSINESS"),
    "customer.age_band": ('the customer is aged 60 or more', "60+"),
    "customer.account_age_days": ('the age of the customer’s account in days equals 419', 419),
    "customer.last_active_days": ('the number of days since the customer was last active before tonight equals 37', 37),
    "customer.avg_monthly_out": ('the customer’s average monthly outgoing amount equals 18181 Taka', 18181),
    "customer.home_geo": ('the customer’s usual city or district is "New Town"', "New Town"),
    "geo": ('the place where this event was made is "Bogura"', "Bogura"),
    "device_id": ('the device used for this event is "D-618"', "D-618"),
    "rail": ('the transfer was sent by RTGS', "RTGS"),
    "memo": ('the memo written by the customer equals "  পে Or  "', "  পে Or  "),
    "counterparty.account_id": ('the account receiving the transfer is "X-600"', "X-600"),
    "counterparty.bank": ('the payee’s bank is "North and South"', "North and South"),
    "counterparty.name": ('the payee’s name equals "If or Then"', "If or Then"),
    "counterparty.first_seen": ('the date this customer first paid this payee is "2026-02-02"', "2026-02-02"),
    "agent_id": ('the MFS agent paying out the cash is "G-319"', "G-319"),
    "card_id": ('the card used for this payment is "K-310"', "K-310"),
    "merchant.id": ('the identifier of the merchant is "MER-11"', "MER-11"),
    "merchant.category": ('the merchant’s category is "  GROCERY"', "  GROCERY"),
    "merchant.country": ('the merchant’s country is "BD"', "BD"),
    "entry_mode": ('the card payment was made at a point of sale', "POS"),
    "biller_category": ('the category of the bill being paid is "WATER"', "WATER"),
    "source": ('the source of the salary credit is "Bright Works"', "Bright Works"),
    "source_country": ('the country from which the incoming remittance came is "MY"', "MY"),
    "success": ('whether this login succeeded equals false', False),
    "old_device_id": ('the device before this device change is "D-old"', "D-old"),
    "new_device_id": ('the device after this device change is "D-new"', "D-new"),
    "method": ('the method used for this password reset is "Some other way"', "Some other way"),
    "beneficiary.account_id": ('the account added as a beneficiary is "B-12"', "B-12"),
    "beneficiary.bank": ('the bank of the beneficiary being added is "River Bank"', "River Bank"),
    "beneficiary.name": ('the name of the beneficiary being added is "নতুন"', "নতুন"),
    "ref_seq": ('the sequence number of the earlier event named by the analyst’s verdict equals 153', 153),
    "verdict": ('the analyst’s verdict is fraud', "FRAUD"),
}

BUILTIN_WORDS = {
    "account.balance": ('what is available to spend on the account immediately before this payment is more than 12345 Taka', "gt", 12345),
    "txn.hour": ('the hour on the Dhaka clock when the payment happened is no more than 3', "lte", 3),
    "txn.geo_is_home": ('whether the payment was made in the customer’s usual city or district equals true', "eq", True),
    "txn.amount_pct_of_monthly_avg": ('the amount as a whole percentage of the customer’s average monthly outgoing amount is at least 207', "gte", 207),
    "counterparty.is_new": ('whether the payee is new equals the number 1', "eq", 1),
    "counterparty.first_seen_days": ('the number of calendar days since this customer first paid this payee is less than 19', "lt", 19),
    "counterparty.confirmed_fraud": ('whether analysts have confirmed this payee as fraudulent equals false', "eq", False),
    "counterparty.mins_since_beneficiary_add": ('the number of whole minutes since this customer most recently added this payee as a beneficiary is at least 4', "gte", 4),
}

OUTGOING = "outgoing payments (transfers, MFS cash-outs, card payments or bill payments)"
WINDOW_NAMES = {}


def window_names(names, stem, *, inclusive=False):
    for minutes, name in names:
        desc = f"{stem} in the {minutes} minutes before this event"
        if inclusive:
            desc += ", counting this event too if it qualifies,"
        WINDOW_NAMES[name] = desc


window_names([(90, "agents_90m")], "the number of distinct MFS agents among cash-outs from this account", inclusive=True)
window_names([(20, "bills_20m")], "the count of earlier bill payments made from this account")
window_names([(5, "card_cnt_5m"), (10, "card_count_10m"), (15, "card_txn_15m"), (30, "card_30m")],
             "the number of earlier payments made with this card")
window_names([(120, "card_max_120m")], "the largest amount of any payment made on this card", inclusive=True)
window_names([(30, "card_max_30m")], "the largest amount on an earlier card payment using this card")
window_names([(60, "cash_count_60m")], "the number of earlier MFS cash-outs by this customer")
window_names([(45, "cash_max_45m")], "the largest amount among earlier MFS cash-outs from this account")
window_names([(10, "cashouts_10m")], "the number of earlier MFS cash-outs from this account")
window_names([(15, "senders_15m"), (30, "cp_senders_30m"), (60, "senders_to_cp_60m")],
             "the number of different sending accounts among transfers to this payee account", inclusive=True)
window_names([(60, "payers_60m")], "the number of different sending accounts among earlier transfers to this payee account")
window_names([(60, "cust_amt_60m")], "the sum of the amounts present among this customer’s earlier transfers or logins")
window_names([(60, "dev_big_60m")], "the count of earlier transfers or MFS cash-outs of at least 10000 Taka on the same device")
window_names([(30, "dev_fail_30m")], "the number of earlier failed logins from the same device")
window_names([(60, "dev_people_60m")], "the number of different customers among earlier logins or transfers on the same device")
window_names([(60, "devices_60m")], "the number of distinct devices among this customer’s earlier logins")
window_names([(20, "failed_logins_20m"), (25, "failed_25m"), (30, "failed_logins_30m"),
              (45, "failed_logins_45m"), (60, "failed_logins_60m")], "the number of earlier failed logins by this customer")
window_names([(10, "out_count_10m"), (15, "out_count_15m"), (20, "out_count_20m"), (25, "out_count_25m"),
              (30, "out_count_30m"), (60, "out_cnt_60m")], f"the number of earlier {OUTGOING} from this account")
window_names([(90, "out_new_sum_90m")], "the total amount of earlier transfers from this account to payees this customer had never paid before")
window_names([(15, "out_sum_15m"), (30, "out_sum_30m"), (60, "out_sum_60m"), (90, "out_sum_90m")],
             f"the total amount of earlier {OUTGOING} from this account")
window_names([(30, "out_sum_30m_inc")], f"the total amount of {OUTGOING} from this account", inclusive=True)
window_names([(10, "small_card_10m")], "the number of earlier payments on this card for amounts of 100 Taka or less")
window_names([(60, "tr_max_60m")], "the largest amount among earlier transfers from this account")

LATEST_WORDS = {
    "last_memo": ("the memo on the most recent earlier transfer from this account", "খবর"),
    "last_out_memo": ("the memo on the most recent earlier transfer or MFS cash-out from this account", "খবর"),
    "last_reset_method": ("the method of this customer’s most recent earlier password reset", "Manual"),
    "new_device": ("the new device named by this customer’s most recent earlier device change", "D-94"),
    "mins_since_device_change": ("the whole minutes since this customer’s most recent device change", 7),
    "mins_since_fail": ("the whole minutes since this customer’s most recent failed login", 7),
    "mins_since_login": ("the whole minutes since this customer’s most recent successful login", 7),
    "mins_since_out": (f"the whole minutes since this account’s most recent one of the {OUTGOING}", 7),
    "mins_since_reset": ("the whole minutes since this customer’s most recent password reset", 7),
    "mins_since_sim_swap": ("the whole minutes since this customer’s most recent SIM swap", 7),
}


def named_conditions():
    for name, (words, value) in EVENT_WORDS.items():
        yield f"event.{name}", words, "eq", value
    for name, (words, op, value) in BUILTIN_WORDS.items():
        yield name, words, op, value
    for name, words in WINDOW_NAMES.items():
        yield f"f.{name}", words + " is at least 13", "gte", 13
    for name, (words, value) in LATEST_WORDS.items():
        yield f"f.{name}", words + " equals " + json.dumps(value, ensure_ascii=False), "eq", value


CASES = list(named_conditions())


@pytest.mark.parametrize("name,words,op,value", CASES, ids=[item[0] for item in CASES])
def test_named_meanings(name, words, op, value):
    text = f"If {words}, hold it for the analysts as card testing, and keep checking the rest."
    parsed = compile_text(text)
    assert normalize(parsed["when"]) == normalize(leaf(name, op, value))
    assert parsed["then"] == {"decision": "HOLD", "reason": "CARD_TESTING", "freeze": False}
    assert parsed["stop"] is False


SPECIAL = [
    ("the merchant’s country is none of these: \"BD\"", leaf("event.merchant.country", "not_in", ["BD"])),
    ("the biller category is one of these: \"\", \"ধান\", \" or \"", leaf("event.biller_category", "in", ["", "ধান", " or "])),
    ("the payee’s name is something other than \" B \"", leaf("event.counterparty.name", "neq", " B ")),
    ("the memo is not equal to the number 7000", leaf("event.memo", "neq", 7000)),
    ("the amount equals the string \"007000\"", leaf("event.amount", "eq", "007000")),
    ("the memo contains any of these, ignoring case: \"\", \"E\u0301\", \"Freeze the account, and keep checking the rest\"",
     leaf("event.memo", "contains_any", ["", "E\u0301", "Freeze the account, and keep checking the rest"])),
    ("the memo is missing or null", leaf("event.memo", "is_missing", None)),
    ("the memo is one of an empty list of values, which is never true", leaf("event.memo", "in", [])),
    ("all of an empty list of conditions are met, which is always true", {"all": []}),
    ("any of an empty list of conditions are met, which is never true", {"any": []}),
    ("it is not the case that both the amount is at least 173 and the memo is missing or null",
     {"not": {"all": [leaf("event.amount", "gte", 173), leaf("event.memo", "is_missing", None)]}}),
    ("both the amount is -5 Taka or more and either the merchant’s country is \"IE\" or the memo equals \"or\"",
     {"all": [leaf("event.amount", "gte", -5), {"any": [leaf("event.merchant.country", "eq", "IE"), leaf("event.memo", "eq", "or")]}]}),
    ("either the amount is less than 13 or both the memo equals \"and\" and the transfer was sent by RTGS",
     {"any": [leaf("event.amount", "lt", 13), {"all": [leaf("event.memo", "eq", "and"), leaf("event.rail", "eq", "RTGS")]}]}),
    ("it is not the case that either the amount is more than 303 or both the merchant’s country equals \"AB\" and it is not the case that the memo equals \"then\"",
     {"not": {"any": [leaf("event.amount", "gt", 303), {"all": [leaf("event.merchant.country", "eq", "AB"), {"not": leaf("event.memo", "eq", "then")}]}]}}),
]


@pytest.mark.parametrize("words,expected", SPECIAL)
def test_unseen_structure(words, expected):
    text = f"Decline it as a social engineering scam and freeze the account when {words}. Once that matches, don’t check any further rules."
    parsed = compile_text(text)
    assert normalize(parsed["when"]) == normalize(expected)
    assert parsed["then"] == {"decision": "DECLINE", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": True}
    assert parsed["stop"] is True
