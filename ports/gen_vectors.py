#!/usr/bin/env python3
"""Generate cross-language conformance vectors from the REFERENCE Python implementation.

Three interop surfaces every port must reproduce byte/bit-exact:

  WINS       deterministic LWW resolution `state.wins(a, b)` for two versions of one key:
             higher lamport, then lexicographically-greater origin_node, then greater content hash.
             Every node, in any language, must pick the SAME winner or the fleet diverges.
  EFFECTIVE  the fail-closed query `state.effective(rec, now, required_level)` ->
             (allowed, reason, level): unknown / revoked / expired / insufficient_level / granted.
  AUDIT      the signed hash-chained ledger: sig = HMAC-SHA256(secret, canon).hex,
             hash = SHA-256(prev + sig).hex, chained from a 64-zero genesis.

TAB-separated (vectors.tsv), plus vectors.json for humans.
  WINS       aLam aOrigin aHash  bLam bOrigin bHash  =>  winner(A|B)
  EFFECTIVE  present revoked level expires_at now required  =>  allowed(1|0) reason level
  AUDIT      secret_hex  canon  =>  sig  hash
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from sf_consentsync.state import ConsentRecord, wins, effective, _canon  # noqa: E402
from sf_consentsync.audit import AuditLog                                 # noqa: E402

SECRET = bytes.fromhex("5f6b6579")


def R(level=1, lamport=1, origin="n1", revoked=False, expires=0.0):
    return ConsentRecord("alice", "billing", level=level, lamport=lamport,
                         origin_node=origin, revoked=revoked, expires_at=expires)


WINS_CASES = [
    (R(lamport=5, origin="n1"), R(lamport=7, origin="n2")),   # B (higher lamport)
    (R(lamport=7, origin="n2"), R(lamport=5, origin="n1")),   # A
    (R(lamport=5, origin="n1", level=1), R(lamport=5, origin="n2", level=2)),  # B (origin tiebreak)
    (R(lamport=5, origin="n2"), R(lamport=5, origin="n1")),   # A (origin tiebreak)
    (R(lamport=5, origin="n1", level=1), R(lamport=5, origin="n1", level=2)),  # hash tiebreak
]

EFFECTIVE_CASES = [
    # (present, revoked, level, expires, now, required)
    (True,  False, 3, 0.0,   0.0,  0),    # granted
    (False, False, 0, 0.0,   0.0,  0),    # unknown
    (True,  True,  0, 0.0,   0.0,  0),    # revoked
    (True,  False, 2, 100.0, 200.0, 0),   # expired
    (True,  False, 2, 100.0, 50.0,  0),   # not yet expired -> granted
    (True,  False, 1, 0.0,   0.0,  3),    # insufficient_level
    (True,  False, 3, 0.0,   0.0,  3),    # exactly meets required -> granted
]


def run_wins():
    rows, js = [], []
    for a, b in WINS_CASES:
        w = wins(a, b)
        winner = "A" if w is a else "B"
        rows.append("\t".join(["WINS", str(a.lamport), a.origin_node, a.hash,
                               str(b.lamport), b.origin_node, b.hash, "=>", winner]))
        js.append(dict(a=dict(lamport=a.lamport, origin=a.origin_node, hash=a.hash),
                       b=dict(lamport=b.lamport, origin=b.origin_node, hash=b.hash), winner=winner))
    return rows, js


def run_effective():
    rows, js = [], []
    for (present, revoked, level, expires, now, required) in EFFECTIVE_CASES:
        rec = None if not present else R(level=level, revoked=revoked, expires=expires)
        ok, reason, lvl = effective(rec, now, required)
        rows.append("\t".join(["EFFECTIVE", str(present), str(revoked), str(level),
                               repr(float(expires)), repr(float(now)), str(required),
                               "=>", "1" if ok else "0", reason, str(lvl)]))
        js.append(dict(present=present, revoked=revoked, level=level, expires=expires,
                       now=now, required=required, allowed=ok, reason=reason, out_level=lvl))
    return rows, js


def run_audit():
    log = AuditLog(secret=SECRET)
    log.append("put",    {"principal": "alice", "domain": "billing", "level": 3}, now=1000.0)
    log.append("merge",  {"state": "abc", "n": 2}, now=1000.5)
    log.append("revoke", {"principal": "alice", "domain": "billing"}, now=1001.0)
    assert log.verify()
    rows, js = [], []
    for e in log.events:
        check = {k: e[k] for k in ("seq", "ts", "kind", "data", "prev_hash")}
        canon = _canon(check)
        rows.append("\t".join(["AUDIT", SECRET.hex(), canon, "=>", e["sig"], e["hash"]]))
        js.append(dict(canon=canon, sig=e["sig"], hash=e["hash"]))
    return rows, js


def main():
    os.makedirs(os.path.join(HERE, "conformance"), exist_ok=True)
    wr, wj = run_wins(); er, ej = run_effective(); ar, aj = run_audit()
    tsv = ["#SECRET\t" + SECRET.hex(), "#GENESIS_PREV\t" + "0" * 64] + wr + er + ar
    with open(os.path.join(HERE, "conformance", "vectors.tsv"), "w") as f:
        f.write("\n".join(tsv) + "\n")
    with open(os.path.join(HERE, "conformance", "vectors.json"), "w") as f:
        json.dump({"secret_hex": SECRET.hex(), "genesis_prev": "0" * 64,
                   "wins": wj, "effective": ej, "audit": aj}, f, indent=2)
    print(f"wrote {len(wj)} wins + {len(ej)} effective + {len(aj)} audit vectors")


if __name__ == "__main__":
    main()
