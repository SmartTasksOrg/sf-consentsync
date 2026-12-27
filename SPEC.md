# SmartConsentSync — specification

## Model

A consent record is `(principal, domain, level, lamport, origin_node, granted_at, expires_at, revoked)`.
State is a map `(principal, domain) -> record`.

## Merge (CRDT LWW-register)

`wins(a, b)`:
1. higher `lamport` wins;
2. else lexicographically-greater `origin_node` wins;
3. else greater content `hash` wins (deterministic final tie-break).

`put` folds one record in; `merge` folds every record of another state in. Both are commutative,
associative and idempotent, so all nodes converge to one `state_hash` regardless of order or
duplication. `origin_node` **must be unique per node** for the tie-break to be meaningful.

## Query (fail-closed)

`effective(rec, now, required_level)` → `(allowed, reason, level)`:
- `None` → `(False, "unknown", 0)`
- `revoked` → `(False, "revoked", 0)`
- `expires_at != 0 and now >= expires_at` → `(False, "expired", 0)`
- `level < required_level` → `(False, "insufficient_level", level)`
- else → `(True, "granted", level)`

Revocation needs no tombstone: a revoke is a record with a higher Lamport clock, so it beats the grant
it supersedes; a re-grant needs a still-higher clock.

## Audit

`sig = HMAC-SHA256(secret, canon(body))`, `hash = SHA-256(prev_hash + sig)`, chained from 64 zeros.
`canon = json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=False)`.

## Conformance

`ports/conformance/vectors.tsv` is generated from this reference. All ports reproduce `wins`,
`effective`, and the audit chain byte/bit-exact.

## Non-goals

Clock generation/policing (caller's responsibility); live multi-node transport; asymmetric signing
(production seals through SmartSeal).
