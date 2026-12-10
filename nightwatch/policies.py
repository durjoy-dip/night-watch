"""Rule outcome aggregation (official 8:31 PM & 9:06 PM clarifications) and multi-hole gap policy."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass


_severity = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}


def aggregate_outcomes(default: dict, outcomes: Sequence[dict]) -> tuple[str, list[str]]:
    """Choose strictest decision (DECLINE > HOLD > APPROVE) and reasons only from winning-decision matches,
    omitting NONE whenever at least one non-NONE winning reason exists and returning ['NONE'] otherwise."""
    if not outcomes:
        return default["decision"], [default["reason"]]
    decision = max((item["decision"] for item in outcomes), key=_severity.__getitem__)
    reasons = dict.fromkeys(
        item["reason"]
        for item in outcomes
        if item["decision"] == decision and item["reason"] != "NONE"
    )
    return decision, list(reasons) or ["NONE"]


@dataclass(frozen=True, slots=True)
class Gap:
    deadline: float | None = None
    skip_to: int | None = None


def gap_policy(next_seq: int, arrivals: Mapping[int, float], now: float, timeout_ms: int) -> Gap:
    """Use the earliest higher admission as evidence for all covered missing slots."""
    if next_seq in arrivals or not arrivals:
        return Gap()
    higher = [seq for seq in arrivals if seq > next_seq]
    if not higher:
        return Gap()
    deadline = min(arrivals[seq] for seq in higher) + timeout_ms / 1000
    return Gap(deadline, min(higher) if now >= deadline else None)
