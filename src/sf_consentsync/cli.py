"""CLI: sf-consentsync version | selftest | demo."""
from __future__ import annotations
import sys
from . import __version__, ConsentState, ConsentRecord, effective, revoke, AuditLog


def _selftest() -> int:
    a = ConsentState(); b = ConsentState()
    # two nodes grant the same principal/domain at different clocks; merge must converge
    a.put(ConsentRecord("alice", "billing", level=2, lamport=5, origin_node="n1"))
    b.put(ConsentRecord("alice", "billing", level=3, lamport=7, origin_node="n2"))
    # merge both directions -> identical state (commutative + idempotent)
    a2 = ConsentState(); a2.merge(a).merge(b)
    b2 = ConsentState(); b2.merge(b).merge(a).merge(b)   # idempotent repeat
    assert a2.state_hash() == b2.state_hash(), "merge not convergent"
    assert a2.get("alice", "billing").level == 3, "LWW did not pick higher clock"

    # revoke at a higher clock beats the grant; a stale re-grant does not
    r = revoke(a2.get("alice", "billing"), lamport=9, origin_node="n1")
    a2.put(r)
    ok, reason, _ = effective(a2.get("alice", "billing"), now=0.0)
    assert not ok and reason == "revoked", "revoke did not win"
    a2.put(ConsentRecord("alice", "billing", level=5, lamport=8, origin_node="n9"))  # stale
    ok, reason, _ = effective(a2.get("alice", "billing"), now=0.0)
    assert not ok and reason == "revoked", "stale grant resurrected a revoked consent"

    # fail-closed: unknown + expired
    assert effective(None, now=0.0)[1] == "unknown"
    exp = ConsentRecord("bob", "pii", level=1, lamport=1, origin_node="n1", expires_at=100.0)
    assert effective(exp, now=200.0)[1] == "expired"
    assert effective(exp, now=50.0)[0] is True

    log = AuditLog(secret=b"k"); log.append("merge", {"state": a2.state_hash()}); assert log.verify()
    print(f"selftest OK: converged state_hash={a2.state_hash()[:16]}..., revoke sticky, fail-closed, audit verified")
    return 0


def _demo() -> int:
    print("=== SmartConsentSync: three nodes converge on conflicting grants ===")
    nodes = {}
    for n, (lvl, lam) in {"n1": (2, 4), "n2": (3, 9), "n3": (1, 6)}.items():
        s = ConsentState()
        s.put(ConsentRecord("alice", "billing", level=lvl, lamport=lam, origin_node=n))
        nodes[n] = s
        print(f"  {n}: granted alice/billing level={lvl} @lamport={lam}")
    gossip = ConsentState()
    for s in nodes.values():
        gossip.merge(s)
    rec = gossip.get("alice", "billing")
    ok, reason, level = effective(rec, now=0.0)
    print(f"  after gossip -> winner origin={rec.origin_node} level={level} ({reason}); "
          f"n2 wins on highest lamport. state_hash={gossip.state_hash()[:16]}...")
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = argv[0] if argv else "version"
    if cmd in ("version", "--version", "-V"):
        print(f"sf-consentsync {__version__}"); return 0
    if cmd in ("selftest", "--selftest"):
        return _selftest()
    if cmd in ("demo", "--demo"):
        return _demo()
    print(__doc__); return 2


if __name__ == "__main__":
    raise SystemExit(main())
