# sf-consentsync

**Convergent, fail-closed consent synchronisation for the SmartFamily agent fleet.**

Every node in a fleet needs the same answer to "may this principal do this, in this domain, right
now?" — even when grants and revocations are authored on different nodes, arrive out of order, or
arrive more than once. `sf-consentsync` keeps that answer consistent with three guarantees:

1. **Convergence (CRDT).** Consent is a last-writer-wins register keyed by `(principal, domain)`,
   ordered by Lamport clock then origin node, with a content-hash final tie-break. The merge is
   commutative, associative and idempotent, so every node reaches the identical state regardless of
   gossip order or duplication. (200-trial randomised convergence fuzz in the test suite.)
2. **Fail-closed queries.** `effective()` denies on unknown, revoked, expired, or insufficient level.
   A revoke carries a higher clock than the grant it supersedes, so a stale re-grant can never
   resurrect it.
3. **Tamper-evident audit.** Every merge/put/revoke is written to an HMAC-SHA256 signed, hash-chained
   ledger; any edit, reorder or drop breaks `verify()`.

It plugs into the IAIso Layer 0 governor as the consent source of truth, or runs standalone.

## Quick start

```bash
pip install sf-consentsync
sf-consentsync demo       # three nodes converge on conflicting grants
sf-consentsync selftest   # merge convergence + sticky revoke + fail-closed + audit
```

```python
from sf_consentsync import ConsentState, ConsentRecord, effective

a = ConsentState(); b = ConsentState()
a.put(ConsentRecord("alice", "billing", level=2, lamport=5, origin_node="n1"))
b.put(ConsentRecord("alice", "billing", level=3, lamport=7, origin_node="n2"))
a.merge(b)                                   # converges; n2's higher clock wins
allowed, reason, level = effective(a.get("alice", "billing"), now=0.0, required_level=2)
```

## Polyglot

The two decision surfaces (`wins`, `effective`) and the signed audit chain are verified **byte/bit-exact**
across **python (reference), node, go, java, php, ruby, c, cpp, rust** — see [`ports/`](ports/). A
mixed-language fleet cannot diverge on who-may-do-what.

## Honesty

The battle record ([`BATTLE_RECORD.md`](BATTLE_RECORD.md)) was produced by a single-model composer in a
sandbox, not the private governed council stack. HMAC signing is the prototype primitive; production
should seal through SmartSeal (asymmetric). Lamport clocks are the caller's responsibility.

Apache-2.0.
