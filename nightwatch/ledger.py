"""One session's balances, holds, fraud confirmations, and decision pipeline."""

from dataclasses import dataclass, replace
import json

from .facts import History, INCOMING, OUTGOING
from .rules import Ruleset, evaluate_rules


def ack() -> dict:
    return {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}


@dataclass(frozen=True, slots=True)
class Account:
    posted: int
    reserved: int = 0
    frozen: bool = False

    @property
    def available(self) -> int:
        return self.posted - self.reserved


@dataclass(frozen=True, slots=True)
class Hold:
    sender: str
    amount: int
    internal_destination: str | None


def _explain(result: dict, capacity_exceeded: bool) -> str:
    decision = result["decision"]
    matches = result["matched_rules"]
    reasons = ", ".join(result["reason_codes"])
    if capacity_exceeded:
        text = "APPROVE because this hour's analyst hold capacity was exhausted"
    elif matches:
        text = f"{decision} by {', '.join(matches)} ({reasons})"
    else:
        text = f"{decision} by the ruleset default ({reasons})"
    if result["actions"]:
        text += ", freezing the account"
    if result["facts"]:
        values = (f"{key}={json.dumps(value, ensure_ascii=False)}"
                  for key, value in result["facts"].items())
        text += "; facts: " + ", ".join(values)
    return text + "."


class Bank:
    def __init__(self, config: dict):
        self.accounts = {row["account_id"]: Account(row["balance"]) for row in config["accounts"]}
        self.hold_capacity = config["hold_capacity_per_hour"]
        self.holds_used: dict[str, int] = {}
        self.open_holds: dict[int, Hold] = {}
        self.transfer_payees: dict[int, str] = {}
        self.confirmed_fraud: set[str] = set()
        self.history = History()

    def apply(self, event: dict, ruleset: Ruleset) -> dict:
        kind = event["type"]
        if kind == "ANALYST_VERDICT":
            return self._verdict(event)
        if kind not in OUTGOING and kind not in INCOMING:
            self.history.add(event)
            return ack()

        sender = event["account_id"]
        source = self.accounts[sender]
        amount = event["amount"]
        payee = event["counterparty"]["account_id"] if kind == "TRANSFER" else None
        destination = payee if kind == "TRANSFER" and event["rail"] == "INTERNAL" else None
        hour = event["ts"][:13]  # All event timestamps carry the Dhaka offset.
        response = {"decision": "APPROVE", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
        changes = {}
        new_hold = None
        if kind in INCOMING:
            changes[sender] = replace(source, posted=source.posted + amount)
            response["explanation"] = "APPROVE because incoming funds are always credited."
        elif source.frozen:
            response.update(decision="DECLINE", reason_codes=["ACCOUNT_FROZEN"],
                            explanation="DECLINE because the source account is frozen.")
        elif source.available < amount:
            response.update(decision="DECLINE", reason_codes=["INSUFFICIENT_FUNDS"],
                            explanation="DECLINE because the available balance is below the amount.")
        else:
            def resolve(name):
                return self.history.resolve(name, event, source.available, self.confirmed_fraud)

            outcome = evaluate_rules(ruleset, resolve)
            decision = outcome["decision"]
            reasons = outcome["reason_codes"]
            full = decision == "HOLD" and self.holds_used.get(hour, 0) >= self.hold_capacity
            if full:
                decision, reasons = "APPROVE", ["HOLD_CAPACITY_EXCEEDED"]
            response.update(decision=decision, reason_codes=reasons,
                            matched_rules=outcome["matched_rules"], facts=outcome["facts"])
            if decision == "APPROVE":
                changes[sender] = replace(source, posted=source.posted - amount)
                self._credit_destination(changes, destination, amount)
            elif decision == "HOLD":
                changes[sender] = replace(source, reserved=source.reserved + amount)
                new_hold = Hold(sender, amount, destination)
            elif outcome["freeze"]:
                changes[sender] = replace(source, frozen=True)
                response["actions"] = [{"type": "FREEZE", "account_id": sender}]
            response["explanation"] = _explain(response, full)
        response["balance_after"] = changes.get(sender, source).available

        # The session writer calls this synchronously. Resolution, explanation, and
        # destination lookup have all finished before publishing any money movement.
        self.history.add(event)
        self.accounts.update(changes)
        if payee is not None:
            self.transfer_payees[event["seq"]] = payee
        if new_hold is not None:
            self.holds_used[hour] = self.holds_used.get(hour, 0) + 1
            self.open_holds[event["seq"]] = new_hold
        return response

    def _credit_destination(self, changes: dict, destination: str | None, amount: int) -> None:
        if destination is not None:
            account = changes.get(destination, self.accounts[destination])
            changes[destination] = replace(account, posted=account.posted + amount)

    def _verdict(self, event: dict) -> dict:
        ref = event["ref_seq"]
        is_fraud = event["verdict"] == "FRAUD"
        hold = self.open_holds.get(ref)
        changes = {}
        if hold is not None:
            sender = self.accounts[hold.sender]
            changes[hold.sender] = replace(sender, reserved=sender.reserved - hold.amount,
                                           posted=sender.posted if is_fraud else sender.posted - hold.amount)
            if not is_fraud:
                self._credit_destination(changes, hold.internal_destination, hold.amount)

        self.history.add(event)
        self.accounts.update(changes)
        if hold is not None:
            del self.open_holds[ref]
        if is_fraud and ref in self.transfer_payees:
            self.confirmed_fraud.add(self.transfer_payees[ref])
        return ack()
