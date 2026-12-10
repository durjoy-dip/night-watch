"""Typed rule execution. Reading facts and matching rules are separate operations."""

from collections.abc import Callable, Iterator
from dataclasses import dataclass
import unicodedata


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    when: dict
    outcome: dict
    stop: bool


@dataclass(frozen=True, slots=True)
class Ruleset:
    default: dict
    rules: tuple[Rule, ...]
    read_set: tuple[str, ...]


def references(condition: dict) -> Iterator[str]:
    if "fact" in condition:
        yield condition["fact"]
    elif "not" in condition:
        yield from references(condition["not"])
    else:
        for child in next(iter(condition.values())):
            yield from references(child)


def _equal(a: object, b: object) -> bool:
    return type(a) is type(b) and a == b


def _normalized(s: str) -> str:
    return unicodedata.normalize("NFC", s).lower()


def compare(fact: object, op: str, value: object) -> bool:
    if op == "is_missing":
        return fact is None
    if type(fact) not in (str, int, bool):
        return False
    if op in ("eq", "neq"):
        return type(fact) is type(value) and ((fact == value) == (op == "eq"))
    if op in ("in", "not_in"):
        return isinstance(value, list) and (any(_equal(fact, v) for v in value) == (op == "in"))
    if op == "contains_any":
        if not isinstance(fact, str) or not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return False
        haystack = _normalized(fact)
        return any(_normalized(needle) in haystack for needle in value)
    if type(fact) is not int or type(value) is not int:
        return False
    if op == "gt":
        return fact > value
    if op == "gte":
        return fact >= value
    if op == "lt":
        return fact < value
    if op == "lte":
        return fact <= value
    return False


def condition_matches(node: dict, resolve: Callable) -> bool:
    if "fact" in node:
        return compare(resolve(node["fact"]), node["op"], node["value"])
    if "not" in node:
        return not condition_matches(node["not"], resolve)
    if "all" in node:
        return all(condition_matches(child, resolve) for child in node["all"])
    return any(condition_matches(child, resolve) for child in node["any"])


def evaluate_rules(compiled: Ruleset, resolve_callable: Callable) -> dict:
    from .policies import aggregate_outcomes

    values = {}

    def resolve(name):
        if name not in values:
            values[name] = None if name.startswith("unknown:") else resolve_callable(name)
        return values[name]

    facts = {name: resolve(name) for name in compiled.read_set}
    matches = []
    for rule in compiled.rules:
        if condition_matches(rule.when, resolve):
            matches.append(rule)
            if rule.stop:
                break
    decision, reasons = aggregate_outcomes(compiled.default, [r.outcome for r in matches])
    return {
        "decision": decision,
        "reason_codes": reasons,
        "matched_rules": [r.id for r in matches],
        "freeze": any(r.outcome["decision"] == "DECLINE" and r.outcome["freeze"] for r in matches),
        "facts": facts,
    }
