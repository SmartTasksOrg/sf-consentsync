"""Does this match what you're seeing?  —  sf-consentsync symptom reproduction.

    python -m pytest tests/test_symptoms.py -q
    python tests/test_symptoms.py

Reproduces the consent/permission symptoms teams report across a fleet, using the
real effective()/revoke() API. Edit principal/domain/level/time to match yours.
"""
import time
import sf_consentsync as c

NOW = time.time()


def check_symptom_missing_record_defaults_open():
    """SYMPTOM: 'a missing permission record let the agent act anyway (default-allow).'
    With a fail-closed check, no record = denied."""
    ok, reason, level = c.effective(None, NOW, required_level=1)
    assert ok is False and reason == "unknown"
    return ok, reason


def check_symptom_revoke_did_not_take_effect():
    """SYMPTOM: 'we revoked access but the agent kept acting.'
    After revoke(), the same check denies — and the merge is revoke-wins, so it
    converges to denied on every node that sees either copy."""
    rec = c.ConsentRecord("agent-7", "payments", 2, 1, "nodeA", NOW, NOW + 3600, False)
    before = c.effective(rec, NOW, 2)
    revoked = c.revoke(rec, 2, "nodeB")
    after = c.effective(revoked, NOW, 2)
    assert before[0] is True and after[0] is False and after[1] == "revoked"
    return before, after


def check_symptom_under_scoped_request_is_denied():
    """SYMPTOM: 'an agent used access beyond what it was granted.'
    A grant at level 1 does not satisfy a level-2 requirement."""
    rec = c.ConsentRecord("agent-7", "payments", 1, 1, "nodeA", NOW, NOW + 3600, False)
    ok, reason, _ = c.effective(rec, NOW, required_level=2)
    assert ok is False
    return ok, reason


if __name__ == "__main__":
    print("=" * 72)
    print("sf-consentsync — do these symptoms match yours?")
    print("=" * 72)
    ok, reason = check_symptom_missing_record_defaults_open()
    print("\n[1] 'A missing permission record let the agent act anyway.'")
    print(f"    UNCONTROLLED: default-allow -> the agent proceeds")
    print(f"    WITH consentsync: effective(None) -> ({ok}, {reason!r})  -> DENIED (fail-closed)")
    before, after = check_symptom_revoke_did_not_take_effect()
    print("\n[2] 'We revoked access but the agent kept acting.'")
    print(f"    before revoke: {before}")
    print(f"    after  revoke: {after}   -> revoke-wins, converges to DENIED on every node")
    ok2, reason2 = check_symptom_under_scoped_request_is_denied()
    print("\n[3] 'An agent used access beyond what it was granted.'")
    print(f"    granted level 1, needs level 2 -> ({ok2}, {reason2!r})  -> DENIED")
    print("\nEdit level / expires_at / required_level to match your own grants and re-run.")
    print("ALL CHECKS PASSED - demonstrated on these example inputs.")
    print("(The control fired on these cases; engineering validity, not a field-efficacy claim.)")

# --- pytest entry points (assertions live in the check_* functions above) ---
def test_symptom_missing_record_defaults_open():
    check_symptom_missing_record_defaults_open()
def test_symptom_revoke_did_not_take_effect():
    check_symptom_revoke_did_not_take_effect()
def test_symptom_under_scoped_request_is_denied():
    check_symptom_under_scoped_request_is_denied()
