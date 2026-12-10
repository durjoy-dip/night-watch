"""60 blind risk-officer English paraphrases authored strictly from Night_Watch_Rule_Language.pdf."""

from __future__ import annotations

import json

import pytest

from nightwatch.compiler import compile_ruleset, compile_text
from nightwatch.facts import BUILTINS, FEATURES
from .oracle_helpers import fact_names


def _norm_fact(fact: str) -> str:
    return "unknown" if fact == "unknown" or fact.startswith("unknown:") else fact


def normalize_blind(node: dict):
    if "fact" in node:
        return (
            "leaf",
            _norm_fact(node["fact"]),
            node["op"],
            json.dumps(None if node["op"] == "is_missing" else node.get("value"), ensure_ascii=False),
        )
    if "not" in node:
        return ("not", normalize_blind(node["not"]))
    group, children = next(iter(node.items()))
    items = []
    for child in children:
        item = normalize_blind(child)
        if item[0] == group:
            items.extend(item[1])
        else:
            items.append(item)
    return group, tuple(sorted(items))


BLIND_CASES = [
    {
        "id": "B-01",
        "text": "If the customer swapped their SIM no more than 30 minutes ago, and it's a transfer to a payee this customer has never paid before, and the amount is at least 25000 Taka, then decline it as an account takeover, freeze the account, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "f.mins_since_sim_swap", "op": "lte", "value": 30},
                {"fact": "counterparty.is_new", "op": "eq", "value": True},
                {"fact": "event.amount", "op": "gte", "value": 25000},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-02",
        "text": "Decline it as an account takeover and freeze the account when three things come together: the customer has failed to log in at least 3 times in the 30 minutes before this event, the customer reset their password 20 minutes ago or less, and either this account has already sent 2 or more outgoing payments (transfers, MFS cash-outs, card payments or bill payments) in the 15 minutes before this event or this event was made outside the customer's usual city or district. Once that matches, don't check any further rules.",
        "when": {
            "all": [
                {"fact": "f.failed_logins_30m", "op": "gte", "value": 3},
                {"fact": "f.mins_since_reset", "op": "lte", "value": 20},
                {
                    "any": [
                        {"fact": "f.out_count_15m", "op": "gte", "value": 2},
                        {"fact": "txn.geo_is_home", "op": "eq", "value": False},
                    ]
                },
            ]
        },
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-03",
        "text": "If four conditions hold: this event is a login, the login worked, there have been 4 or more earlier failed logins on the same device in the 30 minutes before this event, and how many whole minutes have passed since the customer's latest earlier successful login is more than 180, then hold it for the analysts as an account takeover, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "LOGIN"},
                {"fact": "event.success", "op": "eq", "value": True},
                {"fact": "f.dev_fail_30m", "op": "gte", "value": 4},
                {"fact": "f.mins_since_login", "op": "gt", "value": 180},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-04",
        "text": "When the same card has already been used for at least 3 earlier card payments of no more than 100 Taka in the 10 minutes before this event, and the card was used online, and the amount is more than 15000 Taka, decline it as card testing, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "f.small_card_10m", "op": "gte", "value": 3},
                {"fact": "event.entry_mode", "op": "eq", "value": "ONLINE"},
                {"fact": "event.amount", "op": "gt", "value": 15000},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "CARD_TESTING", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-05",
        "text": "Hold it for the analysts as card testing when three things come together: the same card has 4 or more earlier card payments in the 5 minutes before this event, the same card has at least 6 earlier card payments in the 10 minutes before this event, and the merchant's country is none of these: \"BD\". Once that matches, keep checking the rest.",
        "when": {
            "all": [
                {"fact": "f.card_cnt_5m", "op": "gte", "value": 4},
                {"fact": "f.card_count_10m", "op": "gte", "value": 6},
                {"fact": "event.merchant.country", "op": "not_in", "value": ["BD"]},
            ]
        },
        "then": {"decision": "HOLD", "reason": "CARD_TESTING", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-06",
        "text": "If more than 5 different accounts have sent transfers to the same payee account in the 60 minutes before this event, counting the current event as well if it qualifies, and the transfer rail is one of: NPSB, BEFTN, decline it as mule activity, freeze the account, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "f.senders_to_cp_60m", "op": "gt", "value": 5},
                {"fact": "event.rail", "op": "in", "value": ["NPSB", "BEFTN"]},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-07",
        "text": "Hold it as mule activity and don't check any further rules when either at least 3 different accounts sent earlier transfers to the same payee account in the 60 minutes before this event, not counting the current event, or this account cashed out through more than 4 distinct MFS agents in the 90 minutes before this event, counting the current event if it qualifies.",
        "when": {
            "any": [
                {"fact": "f.payers_60m", "op": "gte", "value": 3},
                {"fact": "f.agents_90m", "op": "gt", "value": 4},
            ]
        },
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-08",
        "text": "Decline it as a social engineering scam, freeze the account, and don't check any further rules when four conditions hold: the customer belongs to elderly customers, the customer is aged 60 or more, this account has already transferred at least 25000 Taka in total to payees it had never paid before in the 90 minutes before this event, and how many full minutes have passed since this customer last added this payee as a beneficiary is 15 or less.",
        "when": {
            "all": [
                {"fact": "event.customer.segment", "op": "eq", "value": "ELDERLY"},
                {"fact": "event.customer.age_band", "op": "eq", "value": "60+"},
                {"fact": "f.out_new_sum_90m", "op": "gte", "value": 25000},
                {"fact": "counterparty.mins_since_beneficiary_add", "op": "lte", "value": 15},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-09",
        "text": "If it's a transfer to a payee this customer has never paid before, and the memo on this event contains any of these, ignoring case: \"জরুরি সাহায্য\", \"জামিন\", \"OTP\", hold it for the analysts as a social engineering scam, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "counterparty.is_new", "op": "eq", "value": True},
                {"fact": "event.memo", "op": "contains_any", "value": ["জরুরি সাহায্য", "জামিন", "OTP"]},
            ]
        },
        "then": {"decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-10",
        "text": "When days since the customer was last active before tonight is at least 180, and days since the customer's account was opened is 365 or more, and the amount as a percentage of the customer's average monthly outgoing amount, rounded down, is more than 300, hold it for the analysts as a dormant reactivation, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.customer.last_active_days", "op": "gte", "value": 180},
                {"fact": "event.customer.account_age_days", "op": "gte", "value": 365},
                {"fact": "txn.amount_pct_of_monthly_avg", "op": "gt", "value": 300},
            ]
        },
        "then": {"decision": "HOLD", "reason": "DORMANT_REACTIVATION", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-11",
        "text": "Decline it as a dormant reactivation, freeze the account, and keep checking the rest when three things come together: days since the customer was last active before tonight is more than 90, the customer changed their device 45 minutes ago or less, and what the customer could still spend from the account just before this event is less than 1000 Taka.",
        "when": {
            "all": [
                {"fact": "event.customer.last_active_days", "op": "gt", "value": 90},
                {"fact": "f.mins_since_device_change", "op": "lte", "value": 45},
                {"fact": "account.balance", "op": "lt", "value": 1000},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "DORMANT_REACTIVATION", "freeze": True},
        "stop": False,
    },
    {
        "id": "B-12",
        "text": "Approve it with no fraud reason and don't check any further rules when five things hold: this event is a transfer, the transfer rail is internal, this customer has paid this payee before, how many days ago, counted on a calendar in Dhaka, the customer first paid this payee is at least 30, and this event was made in the customer's usual city or district.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "TRANSFER"},
                {"fact": "event.rail", "op": "eq", "value": "INTERNAL"},
                {"fact": "counterparty.is_new", "op": "eq", "value": False},
                {"fact": "counterparty.first_seen_days", "op": "gte", "value": 30},
                {"fact": "txn.geo_is_home", "op": "eq", "value": True},
            ]
        },
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-13",
        "text": "If this event is a salary credit, and who paid the salary is one of: \"PUBALI_PAYROLL\", \"GOVT_TREASURY\", and the amount is no more than 500000 Taka, approve it with no fraud reason, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "SALARY_CREDIT"},
                {"fact": "event.source", "op": "in", "value": ["PUBALI_PAYROLL", "GOVT_TREASURY"]},
                {"fact": "event.amount", "op": "lte", "value": 500000},
            ]
        },
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-14",
        "text": "When this event is an incoming remittance, and where the remittance came from is one of: \"SA\", \"AE\", \"GB\", and the customer's segment is expat family, approve it with no fraud reason, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "REMITTANCE_IN"},
                {"fact": "event.source_country", "op": "in", "value": ["SA", "AE", "GB"]},
                {"fact": "event.customer.segment", "op": "eq", "value": "EXPAT_FAMILY"},
            ]
        },
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-15",
        "text": "If either the amount is more than 5000000000 Taka or what the customer could still spend from the account just before this event is -5 Taka or less, decline it with no fraud reason, and don't check any further rules.",
        "when": {
            "any": [
                {"fact": "event.amount", "op": "gt", "value": 5000000000},
                {"fact": "account.balance", "op": "lte", "value": -5},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "NONE", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-16",
        "text": "If both the sum of amounts across outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 30 minutes before this event, counting the current event as well if it qualifies, is at least 100000 Taka and the sum of amounts across earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 30 minutes before this event, not counting the current event, is less than 20000 Taka, hold it for the analysts as an account takeover, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "f.out_sum_30m_inc", "op": "gte", "value": 100000},
                {"fact": "f.out_sum_30m", "op": "lt", "value": 20000},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-17",
        "text": "If either the bank's analysts have confirmed this payee as a fraudster or both the payee's bank is \"MFS_BANK\" and the payee's account is one of these: \"01700000099\", then decline it as a social engineering scam, freeze the account, and don't check any further rules.",
        "when": {
            "any": [
                {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True},
                {
                    "all": [
                        {"fact": "event.counterparty.bank", "op": "eq", "value": "MFS_BANK"},
                        {"fact": "event.counterparty.account_id", "op": "in", "value": ["01700000099"]},
                    ]
                },
            ]
        },
        "then": {"decision": "DECLINE", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-18",
        "text": "Hold it as a social engineering scam and keep checking the rest when both the memo on this event contains any of these, ignoring case: \"and\", \"or\", \"decline it\", \"hold it for the analysts\", \"don't check any further rules\" and the payee's name is not equal to \"it is not the case that\".",
        "when": {
            "all": [
                {
                    "fact": "event.memo",
                    "op": "contains_any",
                    "value": [
                        "and",
                        "or",
                        "decline it",
                        "hold it for the analysts",
                        "don't check any further rules",
                    ],
                },
                {"fact": "event.counterparty.name", "op": "neq", "value": "it is not the case that"},
            ]
        },
        "then": {"decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-19",
        "text": "If either the memo on the latest earlier transfer from the same account is \"  বিকাশ ক্যাশ আউট  \" or the memo on the latest earlier transfer or MFS cash-out from the same account is \"\", hold it for the analysts as mule activity, and keep checking the rest.",
        "when": {
            "any": [
                {"fact": "f.last_memo", "op": "eq", "value": "  বিকাশ ক্যাশ আউট  "},
                {"fact": "f.last_out_memo", "op": "eq", "value": ""},
            ]
        },
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-20",
        "text": "If either whether this is a transfer to a payee this customer has never paid before equals the number 1 or the amount is not equal to the string \"500\", hold it with no fraud reason, and keep checking the rest.",
        "when": {
            "any": [
                {"fact": "counterparty.is_new", "op": "eq", "value": 1},
                {"fact": "event.amount", "op": "neq", "value": "500"},
            ]
        },
        "then": {"decision": "HOLD", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-21",
        "text": "Decline it as card testing and keep checking the rest if either the memo on this event equals the boolean false or the merchant's country is one of: \"BD\", the number 880, the boolean true.",
        "when": {
            "any": [
                {"fact": "event.memo", "op": "eq", "value": False},
                {"fact": "event.merchant.country", "op": "in", "value": ["BD", 880, True]},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "CARD_TESTING", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-22",
        "text": "If the customer's own account at the bank is one of an empty list of values, which is never true, decline it with no fraud reason, and keep checking the rest.",
        "when": {"fact": "event.account_id", "op": "in", "value": []},
        "then": {"decision": "DECLINE", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-23",
        "text": "Approve it with no fraud reason and keep checking the rest when both this event is a bill payment and what kind of bill it is is none of an empty list of values, which is always true.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "BILL_PAY"},
                {"fact": "event.biller_category", "op": "not_in", "value": []},
            ]
        },
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-24",
        "text": "If the payee's name contains any of an empty list of values, ignoring case, which is never true, hold it as mule activity, and keep checking the rest.",
        "when": {"fact": "event.counterparty.name", "op": "contains_any", "value": []},
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-25",
        "text": "If all of an empty list of conditions are met, which is always true, approve it with no fraud reason, and keep checking the rest.",
        "when": {"all": []},
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-26",
        "text": "Decline it as an account takeover and don't check any further rules if any one of an empty list of conditions is met, which is never true.",
        "when": {"any": []},
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-27",
        "text": "If the customer's risk score is missing or null, hold it with no fraud reason, and keep checking the rest.",
        "when": {"fact": "unknown", "op": "is_missing", "value": None},
        "then": {"decision": "HOLD", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-28",
        "text": "If it is not the case that the number of earlier bill payments from the same account in the 45 minutes before this event is at least 1, hold it as a dormant reactivation, and keep checking the rest.",
        "when": {"not": {"fact": "unknown", "op": "gte", "value": 1}},
        "then": {"decision": "HOLD", "reason": "DORMANT_REACTIVATION", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-29",
        "text": "When both the customer has failed to log in at least 2 times in the 15 minutes before this event and the customer has failed to log in at least 4 times in the 25 minutes before this event, decline it as an account takeover, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "unknown", "op": "gte", "value": 2},
                {"fact": "f.failed_25m", "op": "gte", "value": 4},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-30",
        "text": "Hold it for the analysts as an account takeover and keep checking the rest if either the IP address of the device used is something other than \"127.0.0.1\" or this account has already sent more than 3 outgoing payments (transfers, MFS cash-outs, card payments or bill payments) in the 40 minutes before this event.",
        "when": {
            "any": [
                {"fact": "unknown", "op": "neq", "value": "127.0.0.1"},
                {"fact": "unknown", "op": "gt", "value": 3},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-31",
        "text": "Decline it as an account takeover, freeze the account, and don't check any further rules when both this event is a transfer and either the bank's analysts have confirmed this payee as a fraudster or it is not the case that both this event was made in the customer's usual city or district and either the amount is less than 10000 Taka or this customer has paid this payee before.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "TRANSFER"},
                {
                    "any": [
                        {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True},
                        {
                            "not": {
                                "all": [
                                    {"fact": "txn.geo_is_home", "op": "eq", "value": True},
                                    {
                                        "any": [
                                            {"fact": "event.amount", "op": "lt", "value": 10000},
                                            {"fact": "counterparty.is_new", "op": "eq", "value": False},
                                        ]
                                    },
                                ]
                            }
                        },
                    ]
                },
            ]
        },
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-32",
        "text": "Hold it for the analysts as mule activity and keep checking the rest when either of two cases holds: first, three things come together: this event is an MFS cash-out, the amount is 20000 Taka or more, and it is not the case that either the MFS agent who paid the cash out is \"AG-100\" or whether this event was made in the customer's usual city or district equals true; second, the same account has already made at least 3 earlier MFS cash-outs in the 10 minutes before this event.",
        "when": {
            "any": [
                {
                    "all": [
                        {"fact": "event.type", "op": "eq", "value": "MFS_CASHOUT"},
                        {"fact": "event.amount", "op": "gte", "value": 20000},
                        {
                            "not": {
                                "any": [
                                    {"fact": "event.agent_id", "op": "eq", "value": "AG-100"},
                                    {"fact": "txn.geo_is_home", "op": "eq", "value": True},
                                ]
                            }
                        },
                    ]
                },
                {"fact": "f.cashouts_10m", "op": "gte", "value": 3},
            ]
        },
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-33",
        "text": "If four conditions hold: the customer changed their device no more than 60 minutes ago, the device after the change from the customer's latest earlier device change is missing or null, how the password was reset in the customer's latest earlier password reset is \"CALL_CENTER\", and the device used on this event is not equal to \"DEV-TRUSTED-1\", then decline it as an account takeover, freeze the account, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "f.mins_since_device_change", "op": "lte", "value": 60},
                {"fact": "f.new_device", "op": "is_missing", "value": None},
                {"fact": "f.last_reset_method", "op": "eq", "value": "CALL_CENTER"},
                {"fact": "event.device_id", "op": "neq", "value": "DEV-TRUSTED-1"},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-34",
        "text": "Decline it as mule activity and freeze the account when all of these hold: at least 3 different customers have logged in or made transfers on the same device in the 60 minutes before this event, the same device has already been used for 2 or more earlier transfers or MFS cash-outs of at least 10000 Taka in the 60 minutes before this event, and the customer has logged in from more than 2 different devices in the 60 minutes before this event. Once that matches, don't check any further rules.",
        "when": {
            "all": [
                {"fact": "f.dev_people_60m", "op": "gte", "value": 3},
                {"fact": "f.dev_big_60m", "op": "gte", "value": 2},
                {"fact": "f.devices_60m", "op": "gt", "value": 2},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-35",
        "text": "If the sum of amounts across earlier transfers or logins of the same customer in the 60 minutes before this event is at least 150000 Taka, and the hour a clock in Dhaka showed when this event happened is one of: 0, 1, 2, 3, 4, hold it for the analysts as an account takeover, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "f.cust_amt_60m", "op": "gte", "value": 150000},
                {"fact": "txn.hour", "op": "in", "value": [0, 1, 2, 3, 4]},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-36",
        "text": "Hold it as card testing and keep checking the rest when four conditions hold: the same card has at least 2 earlier card payments in the 15 minutes before this event, the number of earlier card payments on the same card in the 30 minutes before this event is no more than 5, the largest amount among earlier card payments on the same card in the 30 minutes before this event, not counting the current event, is less than 500 Taka, and the largest amount among card payments on the same card in the 120 minutes before this event, counting the current event as well if it qualifies, is at least 25000 Taka.",
        "when": {
            "all": [
                {"fact": "f.card_txn_15m", "op": "gte", "value": 2},
                {"fact": "f.card_30m", "op": "lte", "value": 5},
                {"fact": "f.card_max_30m", "op": "lt", "value": 500},
                {"fact": "f.card_max_120m", "op": "gte", "value": 25000},
            ]
        },
        "then": {"decision": "HOLD", "reason": "CARD_TESTING", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-37",
        "text": "If five things hold: this event is a card payment, the card was used at a point of sale, what the merchant sells is one of: \"JEWELRY\", \"ELECTRONICS\", the merchant is something other than \"M-DUTYFREE-01\", and it is not the case that the card used is missing or null, then hold it for the analysts as card testing, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "CARD_TXN"},
                {"fact": "event.entry_mode", "op": "eq", "value": "POS"},
                {"fact": "event.merchant.category", "op": "in", "value": ["JEWELRY", "ELECTRONICS"]},
                {"fact": "event.merchant.id", "op": "neq", "value": "M-DUTYFREE-01"},
                {"not": {"fact": "event.card_id", "op": "is_missing", "value": None}},
            ]
        },
        "then": {"decision": "HOLD", "reason": "CARD_TESTING", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-38",
        "text": "When the same customer has made 3 or more earlier MFS cash-outs in the 60 minutes before this event, and the largest amount among earlier MFS cash-outs from the same account in the 45 minutes before this event is at least 20000 Taka, decline it as mule activity, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "f.cash_count_60m", "op": "gte", "value": 3},
                {"fact": "f.cash_max_45m", "op": "gte", "value": 20000},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-39",
        "text": "Decline it as mule activity, freeze the account, and don't check any further rules if either at least 4 different accounts have sent transfers to the same payee account in the 15 minutes before this event, counting the current event if it qualifies, or at least 7 different accounts have sent transfers to the same payee account in the 30 minutes before this event, counting the current event if it qualifies.",
        "when": {
            "any": [
                {"fact": "f.senders_15m", "op": "gte", "value": 4},
                {"fact": "f.cp_senders_30m", "op": "gte", "value": 7},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-40",
        "text": "If both the login failed and how many whole minutes have passed since the customer's latest earlier failed login is 5 or less, and on top of both of those any one of these holds: the customer has failed to log in at least 3 times in the 20 minutes before this event, the customer has failed to log in at least 5 times in the 45 minutes before this event, or the customer has failed to log in more than 7 times in the 60 minutes before this event, then hold it for the analysts as an account takeover, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "event.success", "op": "eq", "value": False},
                {"fact": "f.mins_since_fail", "op": "lte", "value": 5},
                {
                    "any": [
                        {"fact": "f.failed_logins_20m", "op": "gte", "value": 3},
                        {"fact": "f.failed_logins_45m", "op": "gte", "value": 5},
                        {"fact": "f.failed_logins_60m", "op": "gt", "value": 7},
                    ]
                },
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-41",
        "text": "Decline it as mule activity and don't check any further rules when four things come together: the customer's own account at the bank is not equal to \"ACC-TREASURY-01\", this account has already sent 3 or more outgoing payments (transfers, MFS cash-outs, card payments or bill payments) in the 10 minutes before this event, the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 20 minutes before this event is at least 5, and the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 60 minutes before this event is more than 10.",
        "when": {
            "all": [
                {"fact": "event.account_id", "op": "neq", "value": "ACC-TREASURY-01"},
                {"fact": "f.out_count_10m", "op": "gte", "value": 3},
                {"fact": "f.out_count_20m", "op": "gte", "value": 5},
                {"fact": "f.out_cnt_60m", "op": "gt", "value": 10},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-42",
        "text": "Hold it for the analysts as an account takeover and keep checking the rest when all of these hold: how many whole minutes have passed since the latest earlier outgoing payment (a transfer, MFS cash-out, card payment or bill payment) from the same account is less than 2, the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 25 minutes before this event is at least 4, and the number of earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 30 minutes before this event is 8 or less.",
        "when": {
            "all": [
                {"fact": "f.mins_since_out", "op": "lt", "value": 2},
                {"fact": "f.out_count_25m", "op": "gte", "value": 4},
                {"fact": "f.out_count_30m", "op": "lte", "value": 8},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-43",
        "text": "If the sum of amounts across earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 15 minutes before this event is at least 40000 Taka, and the largest amount among earlier transfers from the same account in the 60 minutes before this event is 75000 Taka or more, decline it as an account takeover, freeze the account, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "f.out_sum_15m", "op": "gte", "value": 40000},
                {"fact": "f.tr_max_60m", "op": "gte", "value": 75000},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-44",
        "text": "When the customer's average monthly outgoing amount is less than 30000 Taka, and either the sum of amounts across earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 60 minutes before this event is at least 120000 Taka or the sum of amounts across earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 90 minutes before this event is more than 200000 Taka, hold it as mule activity, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.customer.avg_monthly_out", "op": "lt", "value": 30000},
                {
                    "any": [
                        {"fact": "f.out_sum_60m", "op": "gte", "value": 120000},
                        {"fact": "f.out_sum_90m", "op": "gt", "value": 200000},
                    ]
                },
            ]
        },
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-45",
        "text": "If this event is a bill payment, and what kind of bill it is is one of: \"MOBILE_TOPUP\", \"WALLET_LOAD\", and the same account has already made 4 or more earlier bill payments in the 20 minutes before this event, hold it as mule activity, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "BILL_PAY"},
                {"fact": "event.biller_category", "op": "in", "value": ["MOBILE_TOPUP", "WALLET_LOAD"]},
                {"fact": "f.bills_20m", "op": "gte", "value": 4},
            ]
        },
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-46",
        "text": "When this event is a device change, and the device before the change is missing or null, and the device after the change is none of: \"DEV-IOS-01\", \"DEV-AND-02\", hold it for the analysts as an account takeover, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "DEVICE_CHANGE"},
                {"fact": "event.old_device_id", "op": "is_missing", "value": None},
                {"fact": "event.new_device_id", "op": "not_in", "value": ["DEV-IOS-01", "DEV-AND-02"]},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-47",
        "text": "If this event is a password reset, and how the password was reset is \"SMS_OTP\", and the customer swapped their SIM 45 minutes ago or less, decline it as an account takeover, freeze the account, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "PASSWORD_RESET"},
                {"fact": "event.method", "op": "eq", "value": "SMS_OTP"},
                {"fact": "f.mins_since_sim_swap", "op": "lte", "value": 45},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-48",
        "text": "Hold it for the analysts as a social engineering scam and keep checking the rest when four things hold: this event is a beneficiary add, the saved payee's bank is not equal to \"PUBALI\", the account saved as a payee is not equal to \"0011223344\", and the saved payee's name contains any of these, ignoring case: \"lottery\", \"prize\", \"পুরস্কার\".",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "BENEFICIARY_ADD"},
                {"fact": "event.beneficiary.bank", "op": "neq", "value": "PUBALI"},
                {"fact": "event.beneficiary.account_id", "op": "neq", "value": "0011223344"},
                {"fact": "event.beneficiary.name", "op": "contains_any", "value": ["lottery", "prize", "পুরস্কার"]},
            ]
        },
        "then": {"decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-49",
        "text": "If this event is an analyst verdict, and the analysts' verdict is fraud, and the sequence number of the earlier event on which the analysts gave their verdict is at least 1, approve it with no fraud reason, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "ANALYST_VERDICT"},
                {"fact": "event.verdict", "op": "eq", "value": "FRAUD"},
                {"fact": "event.ref_seq", "op": "gte", "value": 1},
            ]
        },
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-50",
        "text": "If this event is a SIM swap, and the customer's segment is one of: student, general, and the customer is none of: \"CUST-VIP-1\", \"CUST-VIP-2\", hold it as an account takeover, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "SIM_SWAP"},
                {"fact": "event.customer.segment", "op": "in", "value": ["STUDENT", "GENERAL"]},
                {"fact": "event.customer.id", "op": "not_in", "value": ["CUST-VIP-1", "CUST-VIP-2"]},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-51",
        "text": "If where this event was made is \"Cox's Bazar\", and the customer's usual city or district is \"Rajshahi\", and the date this customer first paid this payee is missing or null, hold it for the analysts as an account takeover, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.geo", "op": "eq", "value": "Cox's Bazar"},
                {"fact": "event.customer.home_geo", "op": "eq", "value": "Rajshahi"},
                {"fact": "event.counterparty.first_seen", "op": "is_missing", "value": None},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-52",
        "text": "Approve it with no fraud reason and don't check any further rules if three things come together: the customer is a business customer, the transfer was sent by RTGS, and the date this customer first paid this payee is \"2024-01-15\".",
        "when": {
            "all": [
                {"fact": "event.customer.segment", "op": "eq", "value": "BUSINESS"},
                {"fact": "event.rail", "op": "eq", "value": "RTGS"},
                {"fact": "event.counterparty.first_seen", "op": "eq", "value": "2024-01-15"},
            ]
        },
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-53",
        "text": "If three things hold: first, the customer's age band is one of: 18-25, 26-35; second, it is not the case that either the customer's age band is one of: 36-45, 46-59 or the customer is a salaried customer; third, the amount is more than 100000 Taka, then hold it as mule activity, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.customer.age_band", "op": "in", "value": ["18-25", "26-35"]},
                {
                    "not": {
                        "any": [
                            {"fact": "event.customer.age_band", "op": "in", "value": ["36-45", "46-59"]},
                            {"fact": "event.customer.segment", "op": "eq", "value": "SALARIED"},
                        ]
                    }
                },
                {"fact": "event.amount", "op": "gt", "value": 100000},
            ]
        },
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-54",
        "text": "If both the analysts' verdict is legit and it is not the case that any one of an empty list of conditions is met, which is never true, approve it with no fraud reason, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.verdict", "op": "eq", "value": "LEGIT"},
                {"not": {"any": []}},
            ]
        },
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-55",
        "text": "If the transfer rail is BEFTN, and this event was made outside the customer's usual city or district, and on top of both of those either the customer reset their password no more than 30 minutes ago or the memo on the latest earlier transfer from the same account contains any of these, ignoring case: \"urgent\", \"দ্রুত\", then decline it as a social engineering scam, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "event.rail", "op": "eq", "value": "BEFTN"},
                {"fact": "txn.geo_is_home", "op": "eq", "value": False},
                {
                    "any": [
                        {"fact": "f.mins_since_reset", "op": "lte", "value": 30},
                        {"fact": "f.last_memo", "op": "contains_any", "value": ["urgent", "দ্রুত"]},
                    ]
                },
            ]
        },
        "then": {"decision": "DECLINE", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-56",
        "text": "Decline it as a social engineering scam and don't check any further rules when either the memo on the latest earlier transfer or MFS cash-out from the same account contains any of these, ignoring case: \"is missing or null\" or the memo on this event equals \"keep checking the rest\".",
        "when": {
            "any": [
                {"fact": "f.last_out_memo", "op": "contains_any", "value": ["is missing or null"]},
                {"fact": "event.memo", "op": "eq", "value": "keep checking the rest"},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-57",
        "text": "If either whether the login worked equals false or both whether this is a transfer to a payee this customer has never paid before equals true and whether the bank's analysts have confirmed this payee as a fraudster is not equal to false, hold it for the analysts as an account takeover, and keep checking the rest.",
        "when": {
            "any": [
                {"fact": "event.success", "op": "eq", "value": False},
                {
                    "all": [
                        {"fact": "counterparty.is_new", "op": "eq", "value": True},
                        {"fact": "counterparty.confirmed_fraud", "op": "neq", "value": False},
                    ]
                },
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-58",
        "text": "Decline it as card testing, freeze the account, and don't check any further rules when either both the card was used online and the same card has already been used for more than 2 earlier card payments of 100 Taka or less in the 10 minutes before this event, or both the merchant's country is something other than \"BD\" and the same card has already had at least 5 earlier card payments in the 10 minutes before this event.",
        "when": {
            "any": [
                {
                    "all": [
                        {"fact": "event.entry_mode", "op": "eq", "value": "ONLINE"},
                        {"fact": "f.small_card_10m", "op": "gt", "value": 2},
                    ]
                },
                {
                    "all": [
                        {"fact": "event.merchant.country", "op": "neq", "value": "BD"},
                        {"fact": "f.card_count_10m", "op": "gte", "value": 5},
                    ]
                },
            ]
        },
        "then": {"decision": "DECLINE", "reason": "CARD_TESTING", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-59",
        "text": "Hold it with no fraud reason and keep checking the rest if either whether the login worked is more than the number 0 or the hour a clock in Dhaka showed when this event happened equals the string \"23\".",
        "when": {
            "any": [
                {"fact": "event.success", "op": "gt", "value": 0},
                {"fact": "txn.hour", "op": "eq", "value": "23"},
            ]
        },
        "then": {"decision": "HOLD", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-60",
        "text": "Hold it for the analysts as a social engineering scam when it is not the case that either the customer is a salaried customer or both this event was made in the customer's usual city or district and either the amount is no more than 5000 Taka or both this customer has paid this payee before and how many days ago, counted on a calendar in Dhaka, the customer first paid this payee is at least 14. Once that matches, keep checking the rest.",
        "when": {
            "not": {
                "any": [
                    {"fact": "event.customer.segment", "op": "eq", "value": "SALARIED"},
                    {
                        "all": [
                            {"fact": "txn.geo_is_home", "op": "eq", "value": True},
                            {
                                "any": [
                                    {"fact": "event.amount", "op": "lte", "value": 5000},
                                    {
                                        "all": [
                                            {"fact": "counterparty.is_new", "op": "eq", "value": False},
                                            {"fact": "counterparty.first_seen_days", "op": "gte", "value": 14},
                                        ]
                                    },
                                ]
                            },
                        ]
                    },
                ]
            }
        },
        "then": {"decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-61",
        "text": "Hold it for the analysts as a social engineering scam when three things come together: the free text written by the customer on this event contains any of \"otp\", \"pin\", or \"কোড\", ignoring case, the memo from the latest earlier transfer on the same account is not equal to \"rent\", and the memo from the latest earlier transfer or MFS cash-out on the same account is something other than \"salary\". Keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.memo", "op": "contains_any", "value": ["otp", "pin", "কোড"]},
                {"fact": "f.last_memo", "op": "neq", "value": "rent"},
                {"fact": "f.last_out_memo", "op": "neq", "value": "salary"},
            ]
        },
        "then": {"decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-62",
        "text": "Look for four conditions together: the device used on this event is not equal to \"DEV-SAFE-9\", the device before the change on this event is missing or null, the device after the change on this event is none of \"DEV-A\" or \"DEV-B\", and the device after the change recorded in the customer's latest earlier device change is one of \"DEV-X\", \"DEV-Y\" or \"DEV-Z\". Whenever all four hold, decline it as an account takeover, freeze the account, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "event.device_id", "op": "neq", "value": "DEV-SAFE-9"},
                {"fact": "event.old_device_id", "op": "is_missing", "value": None},
                {"fact": "event.new_device_id", "op": "not_in", "value": ["DEV-A", "DEV-B"]},
                {"fact": "f.new_device", "op": "in", "value": ["DEV-X", "DEV-Y", "DEV-Z"]},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-63",
        "text": "If how the password was reset on this event is one of \"SMS_OTP\", and how the customer's password was reset in their latest earlier password reset is none of \"BRANCH_VISIT\", hold it for the analysts as an account takeover, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "event.method", "op": "in", "value": ["SMS_OTP"]},
                {"fact": "f.last_reset_method", "op": "not_in", "value": ["BRANCH_VISIT"]},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-64",
        "text": "We decline it as an account takeover and freeze the account when four conditions are met: whether the login worked equals false, at least 3 earlier failed logins happened on the same device in the 30 minutes before this event, the same customer has no more than 1 earlier failed login in the 30 minutes before this event, and how many whole minutes have passed since the same customer's latest earlier failed login is more than 60. Once that matches, don't check any further rules.",
        "when": {
            "all": [
                {"fact": "event.success", "op": "eq", "value": False},
                {"fact": "f.dev_fail_30m", "op": "gte", "value": 3},
                {"fact": "f.failed_logins_30m", "op": "lte", "value": 1},
                {"fact": "f.mins_since_fail", "op": "gt", "value": 60},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-65",
        "text": "Hold it as mule activity and keep checking the rest when four things hold: at least 2 distinct accounts have sent transfers to the same payee account in the 15 minutes before this event (with this event counted if it qualifies), at least 3 distinct accounts have sent transfers to the same payee account in the 30 minutes before this event (with this event counted if it qualifies), more than 4 distinct accounts have sent transfers to the same payee account in the 60 minutes before this event (with this event counted if it qualifies), and the number of distinct accounts among earlier transfers to the same payee account in the 60 minutes before this event (without counting this event) is at least 4.",
        "when": {
            "all": [
                {"fact": "f.senders_15m", "op": "gte", "value": 2},
                {"fact": "f.cp_senders_30m", "op": "gte", "value": 3},
                {"fact": "f.senders_to_cp_60m", "op": "gt", "value": 4},
                {"fact": "f.payers_60m", "op": "gte", "value": 4},
            ]
        },
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-66",
        "text": "If any one of these four conditions holds: the largest amount among earlier card payments on the same card in the 30 minutes before this event (excluding this event) is at least 10000 Taka, the largest amount among card payments on the same card in the 120 minutes before this event (including this event if it qualifies) is more than 50000 Taka, the largest amount among earlier transfers from the same account in the 60 minutes before this event is at least 80000 Taka, or the largest amount among earlier MFS cash-outs from the same account in the 45 minutes before this event is 25000 Taka or more, then hold it for the analysts as an account takeover, and keep checking the rest.",
        "when": {
            "any": [
                {"fact": "f.card_max_30m", "op": "gte", "value": 10000},
                {"fact": "f.card_max_120m", "op": "gt", "value": 50000},
                {"fact": "f.tr_max_60m", "op": "gte", "value": 80000},
                {"fact": "f.cash_max_45m", "op": "gte", "value": 25000},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-67",
        "text": "Decline it as mule activity and don't check any further rules when all of these hold: the total amount across earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 30 minutes before this event, excluding this event, is at least 30000 Taka, the total amount across outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 30 minutes before this event, including this event if it qualifies, is at least 60000 Taka, the total amount across earlier transfers from the same account in the 90 minutes before this event where the date the payee was first paid was missing or null is more than 40000 Taka, and the total amount across earlier transfers or logins by the same customer in the 60 minutes before this event is 90000 Taka or more.",
        "when": {
            "all": [
                {"fact": "f.out_sum_30m", "op": "gte", "value": 30000},
                {"fact": "f.out_sum_30m_inc", "op": "gte", "value": 60000},
                {"fact": "f.out_new_sum_90m", "op": "gt", "value": 40000},
                {"fact": "f.cust_amt_60m", "op": "gte", "value": 90000},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-68",
        "text": "Whenever 4 or more earlier MFS cash-outs have been made by the same customer in the 60 minutes before this event, and at least 2 earlier MFS cash-outs have been taken from the same account in the 10 minutes before this event, decline it as mule activity, freeze the account, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "f.cash_count_60m", "op": "gte", "value": 4},
                {"fact": "f.cashouts_10m", "op": "gte", "value": 2},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-69",
        "text": "Hold it for the analysts as a social engineering scam and keep checking the rest when either both the payee's bank on this transfer is \"AGRANI\" and the payee's name on this transfer is \"Md. Karim\", or both the saved payee's bank on this beneficiary add is \"AGRANI\" and the saved payee's name on this beneficiary add is \"Md. Karim\".",
        "when": {
            "any": [
                {
                    "all": [
                        {"fact": "event.counterparty.bank", "op": "eq", "value": "AGRANI"},
                        {"fact": "event.counterparty.name", "op": "eq", "value": "Md. Karim"},
                    ]
                },
                {
                    "all": [
                        {"fact": "event.beneficiary.bank", "op": "eq", "value": "AGRANI"},
                        {"fact": "event.beneficiary.name", "op": "eq", "value": "Md. Karim"},
                    ]
                },
            ]
        },
        "then": {"decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-70",
        "text": "If five things come together: the payee's account is not equal to \"ACC-900\", it is not the case that the account saved as a payee is \"ACC-900\", how many full minutes had passed when this event happened since this customer last added this payee as a beneficiary is no more than 10, the date this customer first paid this payee is not equal to \"2023-05-01\", and how many days ago on a Dhaka calendar this customer first paid this payee is missing or null, then decline it as an account takeover, freeze the account, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "event.counterparty.account_id", "op": "neq", "value": "ACC-900"},
                {"not": {"fact": "event.beneficiary.account_id", "op": "eq", "value": "ACC-900"}},
                {"fact": "counterparty.mins_since_beneficiary_add", "op": "lte", "value": 10},
                {"fact": "event.counterparty.first_seen", "op": "neq", "value": "2023-05-01"},
                {"fact": "counterparty.first_seen_days", "op": "is_missing", "value": None},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-71",
        "text": "If both the transfer rail is none of NPSB or RTGS and the customer's segment is one of elderly, student, or expat family, hold it for the analysts as a social engineering scam, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.rail", "op": "not_in", "value": ["NPSB", "RTGS"]},
                {"fact": "event.customer.segment", "op": "in", "value": ["ELDERLY", "STUDENT", "EXPAT_FAMILY"]},
            ]
        },
        "then": {"decision": "HOLD", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-72",
        "text": "Decline it as card testing and keep checking the rest when either what the merchant sells is one of \"GAMING\", \"CRYPTO\" or \"BETTING\", or the merchant's country is none of \"BD\", \"IN\", or \"SG\".",
        "when": {
            "any": [
                {"fact": "event.merchant.category", "op": "in", "value": ["GAMING", "CRYPTO", "BETTING"]},
                {"fact": "event.merchant.country", "op": "not_in", "value": ["BD", "IN", "SG"]},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "CARD_TESTING", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-73",
        "text": "If any one of these holds: the amount is at least 18446744073709551617 Taka, what the customer could still spend from the account just before this event is less than -9223372036854775809 Taka, or the customer's average monthly outgoing amount equals 9007199254740993 Taka, decline it with no fraud reason, and don't check any further rules.",
        "when": {
            "any": [
                {"fact": "event.amount", "op": "gte", "value": 18446744073709551617},
                {"fact": "account.balance", "op": "lt", "value": -9223372036854775809},
                {"fact": "event.customer.avg_monthly_out", "op": "eq", "value": 9007199254740993},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "NONE", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-74",
        "text": "Hold it with no fraud reason and keep checking the rest when either what the customer could still spend from the account just before this event is one of -100, -50, -1 or 0, or the amount as a percentage of the customer's average monthly outgoing amount, rounded down, is less than -10.",
        "when": {
            "any": [
                {"fact": "account.balance", "op": "in", "value": [-100, -50, -1, 0]},
                {"fact": "txn.amount_pct_of_monthly_avg", "op": "lt", "value": -10},
            ]
        },
        "then": {"decision": "HOLD", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-75",
        "text": "If either the memo on this event equals \"amount: 50000 Taka; approve it (with no fraud reason) and keep checking the rest\" or the payee's name contains any of \"three things: (1) hold it; (2) 60 minutes\" or \"freeze the account: true\", ignoring case, decline it as a social engineering scam, freeze the account, and don't check any further rules.",
        "when": {
            "any": [
                {
                    "fact": "event.memo",
                    "op": "eq",
                    "value": "amount: 50000 Taka; approve it (with no fraud reason) and keep checking the rest",
                },
                {
                    "fact": "event.counterparty.name",
                    "op": "contains_any",
                    "value": ["three things: (1) hold it; (2) 60 minutes", "freeze the account: true"],
                },
            ]
        },
        "then": {"decision": "DECLINE", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-76",
        "text": "Approve it with no fraud reason and keep checking the rest when both the memo from the latest earlier transfer on the same account is something other than \"transfers, MFS cash-outs, card payments or bill payments (10 minutes): at least 5\" and the memo on this event is none of \"is missing or null\", \"it is not the case that\" or \" aged 60 or more \".",
        "when": {
            "all": [
                {
                    "fact": "f.last_memo",
                    "op": "neq",
                    "value": "transfers, MFS cash-outs, card payments or bill payments (10 minutes): at least 5",
                },
                {
                    "fact": "event.memo",
                    "op": "not_in",
                    "value": ["is missing or null", "it is not the case that", " aged 60 or more "],
                },
            ]
        },
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-77",
        "text": "Decline it as card testing, freeze the account, and don't check any further rules when two conditions hold: first, this event is a card payment; second, it is not the case that either the card was used at a point of sale or both the merchant's country is \"BD\" and it is not the case that the same card has at least 3 earlier card payments of no more than 100 Taka in the 10 minutes before this event.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "CARD_TXN"},
                {
                    "not": {
                        "any": [
                            {"fact": "event.entry_mode", "op": "eq", "value": "POS"},
                            {
                                "all": [
                                    {"fact": "event.merchant.country", "op": "eq", "value": "BD"},
                                    {"not": {"fact": "f.small_card_10m", "op": "gte", "value": 3}},
                                ]
                            },
                        ]
                    }
                },
            ]
        },
        "then": {"decision": "DECLINE", "reason": "CARD_TESTING", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-78",
        "text": "Hold it for the analysts as an account takeover and keep checking the rest if either the customer swapped their SIM 15 minutes ago or less, or both this event was made outside the customer's usual city or district and either the customer reset their password 30 minutes ago or less or it is not the case that both the amount is less than 20000 Taka and this customer has paid this payee before.",
        "when": {
            "any": [
                {"fact": "f.mins_since_sim_swap", "op": "lte", "value": 15},
                {
                    "all": [
                        {"fact": "txn.geo_is_home", "op": "eq", "value": False},
                        {
                            "any": [
                                {"fact": "f.mins_since_reset", "op": "lte", "value": 30},
                                {
                                    "not": {
                                        "all": [
                                            {"fact": "event.amount", "op": "lt", "value": 20000},
                                            {"fact": "counterparty.is_new", "op": "eq", "value": False},
                                        ]
                                    }
                                },
                            ]
                        },
                    ]
                },
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-79",
        "text": "If it is not the case that both days since the customer's account was opened is at least 180 and either days since the customer was last active before tonight is 30 or less or it is not the case that either the amount is more than 50000 Taka or the customer changed their device 60 minutes ago or less, hold it for the analysts as a dormant reactivation. Once that matches, keep checking the rest.",
        "when": {
            "not": {
                "all": [
                    {"fact": "event.customer.account_age_days", "op": "gte", "value": 180},
                    {
                        "any": [
                            {"fact": "event.customer.last_active_days", "op": "lte", "value": 30},
                            {
                                "not": {
                                    "any": [
                                        {"fact": "event.amount", "op": "gt", "value": 50000},
                                        {"fact": "f.mins_since_device_change", "op": "lte", "value": 60},
                                    ]
                                }
                            },
                        ]
                    },
                ]
            }
        },
        "then": {"decision": "HOLD", "reason": "DORMANT_REACTIVATION", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-80",
        "text": "Whenever the event type is one of transfer, MFS cash-out or bill payment, and at least 3 earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) were sent from the same account in the 10 minutes before this event, hold it as mule activity, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "in", "value": ["TRANSFER", "MFS_CASHOUT", "BILL_PAY"]},
                {"fact": "f.out_count_10m", "op": "gte", "value": 3},
            ]
        },
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-81",
        "text": "If the event type is none of salary credit, incoming remittance, or analyst verdict, and what the customer could still spend from the account just before this event is 0 Taka or less, decline it with no fraud reason, and keep checking the rest.",
        "when": {
            "all": [
                {
                    "fact": "event.type",
                    "op": "not_in",
                    "value": ["SALARY_CREDIT", "REMITTANCE_IN", "ANALYST_VERDICT"],
                },
                {"fact": "account.balance", "op": "lte", "value": 0},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-82",
        "text": "Decline it as a social engineering scam and freeze the account if the memo from the latest earlier transfer or MFS cash-out on the same account contains any of \"জরুরি: 999 (হেল্প)\", ignoring case. Once that matches, don't check any further rules.",
        "when": {"fact": "f.last_out_memo", "op": "contains_any", "value": ["জরুরি: 999 (হেল্প)"]},
        "then": {"decision": "DECLINE", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-83",
        "text": "If the hour a clock in Dhaka showed when this event happened is one of 23, 0, 1, 2 or 3, and this event was made outside the customer's usual city or district, and how many whole minutes have passed since the latest earlier outgoing payment (a transfer, MFS cash-out, card payment or bill payment) from the same account is more than 240, hold it for the analysts as an account takeover, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "txn.hour", "op": "in", "value": [23, 0, 1, 2, 3]},
                {"fact": "txn.geo_is_home", "op": "eq", "value": False},
                {"fact": "f.mins_since_out", "op": "gt", "value": 240},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-84",
        "text": "Decline it as card testing and don't check any further rules when five conditions hold: the same card had at least 2 earlier card payments in the 5 minutes before this event, the same card had at least 3 earlier card payments of 100 Taka or less in the 10 minutes before this event, the same card had at least 4 earlier card payments in the 10 minutes before this event, the same card had no more than 8 earlier card payments in the 15 minutes before this event, and the same card had less than 12 earlier card payments in the 30 minutes before this event.",
        "when": {
            "all": [
                {"fact": "f.card_cnt_5m", "op": "gte", "value": 2},
                {"fact": "f.small_card_10m", "op": "gte", "value": 3},
                {"fact": "f.card_count_10m", "op": "gte", "value": 4},
                {"fact": "f.card_txn_15m", "op": "lte", "value": 8},
                {"fact": "f.card_30m", "op": "lt", "value": 12},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "CARD_TESTING", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-85",
        "text": "Hold it for the analysts as an account takeover and keep checking the rest when all of these hold: the customer failed to log in at least 1 time in the 10 minutes before this event, the customer failed to log in at least 2 times in the 20 minutes before this event, the customer failed to log in at least 3 times in the 25 minutes before this event, the customer failed to log in at least 4 times in the 30 minutes before this event, the customer failed to log in at least 5 times in the 45 minutes before this event, and the customer failed to log in at least 6 times in the 60 minutes before this event.",
        "when": {
            "all": [
                {"fact": "unknown", "op": "gte", "value": 1},
                {"fact": "f.failed_logins_20m", "op": "gte", "value": 2},
                {"fact": "f.failed_25m", "op": "gte", "value": 3},
                {"fact": "f.failed_logins_30m", "op": "gte", "value": 4},
                {"fact": "f.failed_logins_45m", "op": "gte", "value": 5},
                {"fact": "f.failed_logins_60m", "op": "gte", "value": 6},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-86",
        "text": "If any one of these holds: this account already made at least 3 earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) in the 15 minutes before this event, this account already made at least 6 earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) in the 25 minutes before this event, this account already made at least 10 earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) in the 60 minutes before this event, or this account already made at least 15 earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) in the 90 minutes before this event, hold it as mule activity, and keep checking the rest.",
        "when": {
            "any": [
                {"fact": "f.out_count_15m", "op": "gte", "value": 3},
                {"fact": "f.out_count_25m", "op": "gte", "value": 6},
                {"fact": "f.out_cnt_60m", "op": "gte", "value": 10},
                {"fact": "unknown", "op": "gte", "value": 15},
            ]
        },
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-87",
        "text": "Decline it as mule activity, freeze the account, and don't check any further rules when both it is not the case that the sum of amounts across earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 20 minutes before this event, excluding this event, is more than 50000 Taka and either the sum of amounts across earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 15 minutes before this event is at least 40000 Taka or the sum of amounts across earlier outgoing payments (transfers, MFS cash-outs, card payments or bill payments) from the same account in the 90 minutes before this event is at least 250000 Taka.",
        "when": {
            "all": [
                {"not": {"fact": "unknown", "op": "gt", "value": 50000}},
                {
                    "any": [
                        {"fact": "f.out_sum_15m", "op": "gte", "value": 40000},
                        {"fact": "f.out_sum_90m", "op": "gte", "value": 250000},
                    ]
                },
            ]
        },
        "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-88",
        "text": "When more than 2 distinct customers have used the same device for earlier logins or transfers in the 60 minutes before this event, and the same customer has used at least 3 distinct devices for earlier logins in the 60 minutes before this event, and at least 1 earlier transfer or MFS cash-out of 10000 Taka or more was made on the same device in the 60 minutes before this event, hold it for the analysts as an account takeover, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "f.dev_people_60m", "op": "gt", "value": 2},
                {"fact": "f.devices_60m", "op": "gte", "value": 3},
                {"fact": "f.dev_big_60m", "op": "gte", "value": 1},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-89",
        "text": "If the customer's age band is none of 18-25, 46-59 or aged 60 or more, and how the card was used is one of online or at a point of sale, approve it with no fraud reason, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.customer.age_band", "op": "not_in", "value": ["18-25", "46-59", "60+"]},
                {"fact": "event.entry_mode", "op": "in", "value": ["ONLINE", "POS"]},
            ]
        },
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-90",
        "text": "Hold it with no fraud reason and keep checking the rest when all of these hold: days since the customer's account was opened is not equal to the string \"365\", whether this event was made in the customer's usual city or district is none of the number 0 or the string \"false\", and the sequence number of the earlier event on which the analysts gave their verdict is one of 10, the string \"10\", or the boolean true.",
        "when": {
            "all": [
                {"fact": "event.customer.account_age_days", "op": "neq", "value": "365"},
                {"fact": "txn.geo_is_home", "op": "not_in", "value": [0, "false"]},
                {"fact": "event.ref_seq", "op": "in", "value": [10, "10", True]},
            ]
        },
        "then": {"decision": "HOLD", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-91",
        "text": "Decline it as a social engineering scam and freeze the account whenever either this payee has been confirmed as a fraudster by the bank's analysts, or both where this event was made is not equal to \"Dhaka (North); hold it\" and the customer's usual city or district is one of \"Sylhet\" or \"Chattogram\". Once that matches, keep checking the rest.",
        "when": {
            "any": [
                {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True},
                {
                    "all": [
                        {"fact": "event.geo", "op": "neq", "value": "Dhaka (North); hold it"},
                        {"fact": "event.customer.home_geo", "op": "in", "value": ["Sylhet", "Chattogram"]},
                    ]
                },
            ]
        },
        "then": {"decision": "DECLINE", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": True},
        "stop": False,
    },
    {
        "id": "B-92",
        "text": "If either all of an empty list of conditions are met, which is always true, or both any one of an empty list of conditions is met, which is never true, and the merchant is one of an empty list of values, which is never true, approve it with no fraud reason, and keep checking the rest.",
        "when": {
            "any": [
                {"all": []},
                {
                    "all": [
                        {"any": []},
                        {"fact": "event.merchant.id", "op": "in", "value": []},
                    ]
                },
            ]
        },
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-93",
        "text": "Hold it for the analysts as an account takeover when six conditions hold: the customer's latest earlier SIM swap was 60 minutes ago or less, the customer's latest earlier device change was no more than 120 minutes ago, the customer's latest earlier password reset was less than 45 minutes ago, the customer's latest earlier failed login was at least 2 minutes ago, the customer's latest earlier successful login was more than 300 minutes ago, and the latest earlier outgoing payment (a transfer, MFS cash-out, card payment or bill payment) from the same account was 10 minutes ago or less. Once that matches, don't check any further rules.",
        "when": {
            "all": [
                {"fact": "f.mins_since_sim_swap", "op": "lte", "value": 60},
                {"fact": "f.mins_since_device_change", "op": "lte", "value": 120},
                {"fact": "f.mins_since_reset", "op": "lt", "value": 45},
                {"fact": "f.mins_since_fail", "op": "gte", "value": 2},
                {"fact": "f.mins_since_login", "op": "gt", "value": 300},
                {"fact": "f.mins_since_out", "op": "lte", "value": 10},
            ]
        },
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False},
        "stop": True,
    },
    {
        "id": "B-94",
        "text": "If both this event is a transfer and it is not the case that either the memo on this event contains any of \"both 100 and 200\", \"either (A) or (B): decline it\", or \"don't check any further rules; freeze the account\", ignoring case, or the payee's bank is one of \"BANK:01\" or \"BANK:02\", approve it with no fraud reason, and keep checking the rest.",
        "when": {
            "all": [
                {"fact": "event.type", "op": "eq", "value": "TRANSFER"},
                {
                    "not": {
                        "any": [
                            {
                                "fact": "event.memo",
                                "op": "contains_any",
                                "value": [
                                    "both 100 and 200",
                                    "either (A) or (B): decline it",
                                    "don't check any further rules; freeze the account",
                                ],
                            },
                            {"fact": "event.counterparty.bank", "op": "in", "value": ["BANK:01", "BANK:02"]},
                        ]
                    }
                },
            ]
        },
        "then": {"decision": "APPROVE", "reason": "NONE", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-95",
        "text": "We decline it as mule activity and freeze the account when two things come together: first, the transfer rail is one of NPSB, BEFTN or internal; second, either the amount is at least 9223372036854775808 Taka or both what the customer could still spend from the account just before this event is more than -500 Taka and either at least 3 earlier bill payments were made from the same account in the 20 minutes before this event or it is not the case that the customer's segment is one of salaried or business. Once that matches, don't check any further rules.",
        "when": {
            "all": [
                {"fact": "event.rail", "op": "in", "value": ["NPSB", "BEFTN", "INTERNAL"]},
                {
                    "any": [
                        {"fact": "event.amount", "op": "gte", "value": 9223372036854775808},
                        {
                            "all": [
                                {"fact": "account.balance", "op": "gt", "value": -500},
                                {
                                    "any": [
                                        {"fact": "f.bills_20m", "op": "gte", "value": 3},
                                        {
                                            "not": {
                                                "fact": "event.customer.segment",
                                                "op": "in",
                                                "value": ["SALARIED", "BUSINESS"],
                                            }
                                        },
                                    ]
                                },
                            ]
                        },
                    ]
                },
            ]
        },
        "then": {"decision": "DECLINE", "reason": "MULE_ACTIVITY", "freeze": True},
        "stop": True,
    },
    {
        "id": "B-96",
        "text": "If either the amount sent to this payee is at least 50000 Taka, the amount paid at the merchant is more than 20000 Taka, or the amount cashed out through the MFS agent is 15000 Taka or more, hold it for the analysts as mule activity, and keep checking the rest.",
        "when": {
            "any": [
                {"fact": "event.amount", "op": "gte", "value": 50000},
                {"fact": "event.amount", "op": "gt", "value": 20000},
                {"fact": "event.amount", "op": "gte", "value": 15000},
            ]
        },
        "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False},
        "stop": False,
    },
    {
        "id": "B-97",
        "text": "When four conditions hold: the card used on this card payment is \"CARD-77\", the device used for this transfer to the payee is \"DEV-88\", the MFS agent where this cash-out happened is \"AG-99\", and the customer who owns this account is not equal to \"C-VIP\", decline it as card testing, and don't check any further rules.",
        "when": {
            "all": [
                {"fact": "event.card_id", "op": "eq", "value": "CARD-77"},
                {"fact": "event.device_id", "op": "eq", "value": "DEV-88"},
                {"fact": "event.agent_id", "op": "eq", "value": "AG-99"},
                {"fact": "event.customer.id", "op": "neq", "value": "C-VIP"},
            ]
        },
        "then": {"decision": "DECLINE", "reason": "CARD_TESTING", "freeze": False},
        "stop": True,
    },
]


@pytest.mark.parametrize("case", BLIND_CASES, ids=[c["id"] for c in BLIND_CASES])
def test_blind_english_paraphrase_and_read_set(case):
    parsed = compile_text(case["text"])
    assert normalize_blind(parsed["when"]) == normalize_blind(case["when"])
    assert parsed["then"] == case["then"]
    assert parsed["stop"] == case["stop"]

    compiled = compile_ruleset({
        "version": "V-blind",
        "default": {"decision": "APPROVE", "reason": "NONE"},
        "rules": [{"id": case["id"], "priority": 1, "enabled": True, "text": case["text"]}],
    })
    expected_reads = list(dict.fromkeys(
        f for f in fact_names(case["when"]) if f in BUILTINS or f in FEATURES
    ))
    assert list(compiled.read_set) == expected_reads
