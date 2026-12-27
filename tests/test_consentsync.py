"""Unit + chaos tests for sf-consentsync. Run: PYTHONPATH=src python -m pytest tests/ -q"""
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from sf_consentsync import ConsentRecord, ConsentState, effective, wins, revoke, AuditLog


def rec(p="alice", d="billing", level=1, lamport=1, origin="n1", **kw):
    return ConsentRecord(p, d, level=level, lamport=lamport, origin_node=origin, **kw)


# ---- deterministic LWW ---------------------------------------------------------------
def test_higher_lamport_wins():
    a = rec(lamport=5, origin="n1"); b = rec(lamport=7, origin="n2")
    assert wins(a, b) is b and wins(b, a) is b


def test_lamport_tie_breaks_on_origin():
    a = rec(lamport=5, origin="n1", level=1); b = rec(lamport=5, origin="n2", level=2)
    assert wins(a, b) is b and wins(b, a) is b   # "n2" > "n1"


def test_full_tie_breaks_on_hash_deterministically():
    a = rec(lamport=5, origin="n1", level=1); b = rec(lamport=5, origin="n1", level=2)
    assert wins(a, b) is wins(b, a)              # order-independent


# ---- merge algebra: commutative, associative, idempotent -----------------------------
def test_merge_commutative_and_idempotent():
    a = ConsentState(); a.put(rec(lamport=5, origin="n1", level=2))
    b = ConsentState(); b.put(rec(lamport=7, origin="n2", level=3))
    ab = ConsentState(); ab.merge(a).merge(b)
    ba = ConsentState(); ba.merge(b).merge(a).merge(a).merge(b)   # repeats = idempotent
    assert ab.state_hash() == ba.state_hash()
    assert ab.get("alice", "billing").level == 3


# ---- revocation is sticky against stale re-grants ------------------------------------
def test_revoke_beats_stale_grant():
    s = ConsentState()
    s.put(rec(lamport=3, origin="n1", level=2))
    s.put(revoke(s.get("alice", "billing"), lamport=9, origin_node="n1"))
    assert effective(s.get("alice", "billing"), now=0.0)[1] == "revoked"
    s.put(rec(lamport=8, origin="n9", level=5))   # stale (lower clock than the revoke)
    assert effective(s.get("alice", "billing"), now=0.0)[1] == "revoked"


def test_regrant_above_revoke_wins():
    s = ConsentState()
    s.put(rec(lamport=3, origin="n1", level=2))
    s.put(revoke(s.get("alice", "billing"), lamport=9, origin_node="n1"))
    s.put(rec(lamport=12, origin="n1", level=4))  # fresh grant above the revoke
    ok, reason, level = effective(s.get("alice", "billing"), now=0.0)
    assert ok and reason == "granted" and level == 4


# ---- fail-closed queries -------------------------------------------------------------
def test_unknown_denies():
    assert effective(None, now=0.0) == (False, "unknown", 0)


def test_expired_denies():
    r = rec(expires_at=100.0)
    assert effective(r, now=200.0)[1] == "expired"
    assert effective(r, now=50.0)[0] is True


def test_insufficient_level_denies():
    r = rec(level=1)
    assert effective(r, now=0.0, required_level=3)[1] == "insufficient_level"
    assert effective(r, now=0.0, required_level=1)[0] is True


# ---- audit chain ---------------------------------------------------------------------
def test_audit_detects_tamper():
    log = AuditLog(secret=b"s")
    log.append("put", {"x": 1}); log.append("merge", {"y": 2})
    assert log.verify()
    log.events[0]["data"]["x"] = 99
    assert not log.verify()


# ---- CHAOS: random gossip orders must all converge to one state ----------------------
def test_chaos_convergence():
    random.seed(1234)
    for trial in range(200):
        # author a pool of random records across keys/nodes/clocks
        pool = []
        for i in range(random.randint(5, 30)):
            pool.append(rec(
                p=random.choice(["alice", "bob", "carol"]),
                d=random.choice(["billing", "pii", "admin"]),
                level=random.randint(0, 5),
                lamport=random.randint(1, 20),
                origin=random.choice(["n1", "n2", "n3", "n4"]),
                revoked=random.random() < 0.2,
            ))
        # replay the pool into several nodes in different shuffled orders, with duplicates
        hashes = set()
        for _ in range(5):
            order = pool[:] * random.randint(1, 3)
            random.shuffle(order)
            s = ConsentState()
            for r in order:
                s.put(r)
            hashes.add(s.state_hash())
        assert len(hashes) == 1, f"trial {trial}: diverged into {len(hashes)} states"


if __name__ == "__main__":
    import pytest
    raise SystemExit(pytest.main([__file__, "-q"]))


# ---- hardening (battle defect CS-SEC-01): malformed records rejected -----------------
def test_malformed_records_rejected():
    import pytest
    for bad in [
        dict(p=""),                       # empty principal
        dict(d=""),                       # empty domain
        dict(origin=""),                  # empty origin
        dict(level=-1),                   # negative level
        dict(lamport=-5),                 # negative clock
    ]:
        with pytest.raises(ValueError):
            rec(**bad)
