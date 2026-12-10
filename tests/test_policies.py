from nightwatch.policies import Gap, aggregate_outcomes, gap_policy


def test_severity_reason_order_and_default_are_independent():
    default = {"decision": "HOLD", "reason": "CARD_TESTING"}
    assert aggregate_outcomes(default, []) == ("HOLD", ["CARD_TESTING"])
    outcomes = [
        {"decision": "APPROVE", "reason": "NONE"},
        {"decision": "HOLD", "reason": "MULE_ACTIVITY"},
        {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER"},
        {"decision": "HOLD", "reason": "MULE_ACTIVITY"},
    ]
    assert aggregate_outcomes(default, outcomes) == ("DECLINE", ["MULE_ACTIVITY", "ACCOUNT_TAKEOVER"])
    assert aggregate_outcomes(default, outcomes[:1]) == ("APPROVE", ["NONE"])


def test_gap_deadline_tracks_first_evidence_through_partial_fills():
    pending = {8: 0.0, 5: 0.5}
    assert gap_policy(2, pending, 1.499, 1500) == Gap(1.5)
    assert gap_policy(2, pending, 1.5, 1500) == Gap(1.5, 5)
    assert gap_policy(5, pending, 2.0, 1500) == Gap()
    assert gap_policy(6, {8: 0.0}, 1.51, 1500) == Gap(1.5, 8)
    assert gap_policy(9, {}, 10.0, 1500) == Gap()
