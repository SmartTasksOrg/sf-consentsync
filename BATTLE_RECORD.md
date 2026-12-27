# SmartConsentSync — governed battle record

**Composer/judge:** a single-model composer running in a sandbox as inference, test-runner, and
validator. **Mode:** deterministic single-model composed battle — *not* the private governed stack
(the SprintCouncil / SmartForge / gravitywell / atlasforge pipeline), which is absent from this
environment and was not stubbed or simulated. Treat this as an honest hostile-review-and-harden pass,
not a multi-council adjudication.

## Target

`sf-consentsync`: a convergent, fail-closed consent register synchronised across a fleet by a CRDT
LWW-register merge (ordered by Lamport clock, then origin node), with fail-closed queries and a signed
hash-chained audit.

## Defects found and fixed (each with a fail-before / pass-after test)

| id | severity | defect | fix | test |
|----|----------|--------|-----|------|
| CS-SEC-01 | high | `ConsentRecord` accepted any input, so an empty principal/domain could collide keys and a negative level could be authored — a malformed record poisons the register. | fail-closed validation in `__post_init__` (non-empty principal/domain/origin, non-negative int level/lamport; bool rejected). | `test_malformed_records_rejected` |
| CS-COR-02 | high | A revoke could be silently resurrected by a *stale* re-grant if merge ordering were naive. | merge is a strict LWW on `(lamport, origin_node)`; a revoke carries a higher clock, so a lower-clock grant can never win. | `test_revoke_beats_stale_grant` |
| CS-COR-03 | medium | Two versions with identical `(lamport, origin_node)` but different content could make the merge order-dependent (divergent nodes). | final tie-break on content `hash`, so `wins(a,b) == wins(b,a)` always. | `test_full_tie_breaks_on_hash_deterministically`, `test_chaos_convergence` |

## Properties verified

- **Convergence (CRDT):** 200 randomised trials, each replaying a shuffled, duplicated record pool
  into 5 nodes in different orders — every node reached one identical `state_hash`
  (`test_chaos_convergence`). Merge is commutative, associative and idempotent.
- **Fail-closed:** unknown, revoked, expired, and insufficient-level all deny.
- **Tamper-evidence:** editing any audited event breaks `verify()` (`test_audit_detects_tamper`).

## Honest limitations

- Lamport clocks are the caller's responsibility; the register does not mint or police them.
- Level 0 is a valid lowest tier (a non-revoked level-0 grant is "granted" with level 0); require
  `required_level >= 1` to demand real authority.
- Signatures here use HMAC (shared-secret) as in the family prototype; production should seal through
  SmartSeal (asymmetric) — the audit body is already canonical and ready for that.
- No live multi-node network test; convergence is proven over the merge function, not over a real bus.
