"""Consent state: a convergent, fail-closed register of who may do what, synchronised across a fleet.

Each node holds consent records keyed by (principal, domain). Nodes gossip their records and MERGE.
The merge is a deterministic last-writer-wins register ordered by (lamport, origin_node): the record
with the higher Lamport clock wins, ties broken by the lexicographically-greater origin node id. This
is associative, commutative and idempotent, so every node converges to the identical state regardless
of the order or number of times it sees each record (a CRDT LWW-register).

Revocation needs no special case: a revoke is just a record with a higher Lamport clock, so it beats
the grant it supersedes, and a later re-grant needs a still-higher clock. Expiry is evaluated at query
time, never at merge time, so clocks stay comparable across nodes with skew.

effective() is fail-closed: unknown principal/domain, a revoked record, or an expired record all deny.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass(frozen=True)
class ConsentRecord:
    principal: str
    domain: str
    level: int                 # authority tier granted (higher = stronger); meaningless if revoked
    lamport: int               # monotonic logical clock at the origin when written
    origin_node: str           # node id that authored this version (tie-breaker, must be unique per node)
    granted_at: float = 0.0
    expires_at: float = 0.0    # 0 = never expires
    revoked: bool = False

    def __post_init__(self):
        # fail-closed: a malformed record must never enter the register and poison a key
        if not self.principal or not isinstance(self.principal, str):
            raise ValueError("principal must be a non-empty string")
        if not self.domain or not isinstance(self.domain, str):
            raise ValueError("domain must be a non-empty string")
        if not self.origin_node or not isinstance(self.origin_node, str):
            raise ValueError("origin_node must be a non-empty string")
        if not isinstance(self.level, int) or isinstance(self.level, bool) or self.level < 0:
            raise ValueError("level must be a non-negative integer")
        if not isinstance(self.lamport, int) or isinstance(self.lamport, bool) or self.lamport < 0:
            raise ValueError("lamport must be a non-negative integer")

    def key(self) -> tuple:
        return (self.principal, self.domain)

    def canonical(self) -> str:
        return _canon({
            "principal": self.principal, "domain": self.domain, "level": self.level,
            "lamport": self.lamport, "origin_node": self.origin_node,
            "granted_at": self.granted_at, "expires_at": self.expires_at, "revoked": self.revoked,
        })

    @property
    def hash(self) -> str:
        return hashlib.sha256(self.canonical().encode("utf-8")).hexdigest()


def wins(a: ConsentRecord, b: ConsentRecord) -> ConsentRecord:
    """Deterministic winner of two versions of the SAME key: higher (lamport, origin_node)."""
    if a.lamport != b.lamport:
        return a if a.lamport > b.lamport else b
    if a.origin_node != b.origin_node:
        return a if a.origin_node > b.origin_node else b
    # identical ordering key: tie-break on content hash so the result is still deterministic
    return a if a.hash >= b.hash else b


class ConsentState:
    """A convergent map (principal, domain) -> winning ConsentRecord."""

    def __init__(self):
        self._m: dict[tuple, ConsentRecord] = {}

    def put(self, rec: ConsentRecord) -> ConsentRecord:
        cur = self._m.get(rec.key())
        self._m[rec.key()] = rec if cur is None else wins(cur, rec)
        return self._m[rec.key()]

    def merge(self, other: "ConsentState") -> "ConsentState":
        for rec in other._m.values():
            self.put(rec)
        return self

    def get(self, principal: str, domain: str) -> ConsentRecord | None:
        return self._m.get((principal, domain))

    def records(self):
        # deterministic order for hashing / iteration
        return [self._m[k] for k in sorted(self._m.keys())]

    def state_hash(self) -> str:
        return hashlib.sha256("".join(r.hash for r in self.records()).encode("utf-8")).hexdigest()


def effective(rec: ConsentRecord | None, now: float, required_level: int = 0) -> tuple[bool, str, int]:
    """Fail-closed decision. Returns (allowed, reason, level)."""
    if rec is None:
        return False, "unknown", 0
    if rec.revoked:
        return False, "revoked", 0
    if rec.expires_at and now >= rec.expires_at:
        return False, "expired", 0
    if rec.level < required_level:
        return False, "insufficient_level", rec.level
    return True, "granted", rec.level


def revoke(rec: ConsentRecord, lamport: int, origin_node: str) -> ConsentRecord:
    """Author a revocation that supersedes `rec` (higher clock)."""
    return replace(rec, revoked=True, level=0, lamport=lamport, origin_node=origin_node)
