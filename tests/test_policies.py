from nightwatch.policies import Gap, aggregate_outcomes, gap_policy


def test_severity_winning_reason_filtering_and_default():
    default = {"decision": "HOLD", "reason": "CARD_TESTING"}
    assert aggregate_outcomes(default, []) == ("HOLD", ["CARD_TESTING"])
    outcomes = [
        {"decision": "APPROVE", "reason": "DORMANT_REACTIVATION"},
        {"decision": "HOLD", "reason": "MULE_ACTIVITY"},
        {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER"},
        {"decision": "HOLD", "reason": "CARD_TESTING"},
        {"decision": "DECLINE", "reason": "NONE"},
        {"decision": "DECLINE", "reason": "SOCIAL_ENGINEERING_SCAM"},
        {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER"},
    ]
    assert aggregate_outcomes(default, outcomes) == ("DECLINE", ["ACCOUNT_TAKEOVER", "SOCIAL_ENGINEERING_SCAM"])
    assert aggregate_outcomes(default, outcomes[:2]) == ("HOLD", ["MULE_ACTIVITY"])
    assert aggregate_outcomes(default, [{"decision": "HOLD", "reason": "MULE_ACTIVITY"}, {"decision": "DECLINE", "reason": "NONE"}]) == ("DECLINE", ["NONE"])
    assert aggregate_outcomes(default, [{"decision": "DECLINE", "reason": "NONE"}, {"decision": "DECLINE", "reason": "NONE"}]) == ("DECLINE", ["NONE"])
    assert aggregate_outcomes(default, [{"decision": "DECLINE", "reason": "NONE"}, {"decision": "DECLINE", "reason": "MULE_ACTIVITY"}, {"decision": "DECLINE", "reason": "NONE"}]) == ("DECLINE", ["MULE_ACTIVITY"])
    assert aggregate_outcomes(default, [{"decision": "HOLD", "reason": "NONE"}, {"decision": "HOLD", "reason": "CARD_TESTING"}]) == ("HOLD", ["CARD_TESTING"])
    assert aggregate_outcomes(default, [{"decision": "APPROVE", "reason": "NONE"}, {"decision": "APPROVE", "reason": "CARD_TESTING"}, {"decision": "APPROVE", "reason": "NONE"}]) == ("APPROVE", ["CARD_TESTING"])
    assert aggregate_outcomes(default, [{"decision": "APPROVE", "reason": "NONE"}]) == ("APPROVE", ["NONE"])


def test_gap_deadline_tracks_first_evidence_through_partial_fills():
    pending = {8: 0.0, 5: 0.5}
    assert gap_policy(2, pending, 1.499, 1500) == Gap(1.5)
    assert gap_policy(2, pending, 1.5, 1500) == Gap(1.5, 5)
    assert gap_policy(5, pending, 2.0, 1500) == Gap()
    assert gap_policy(6, {8: 0.0}, 1.51, 1500) == Gap(1.5, 8)
    assert gap_policy(9, {}, 10.0, 1500) == Gap()
