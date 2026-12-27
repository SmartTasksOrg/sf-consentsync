# sf-consentsync

**Convergent, fail-closed consent across a fleet — who-may-do-what stays in sync on every node, with a hash-chained trail of every change.**

```
pip install sf-consentsync        # one command · imports out of the box
```

Part of the **IAIso** family: one answer to "is this allowed, right now?" — everywhere at once.

---

## ⚠️  1 · The problem you already have

Permissions live in five places and agree in none. You revoke an agent's access on one node; two others never got the memo and keep acting. "Revoked" that isn't instant and everywhere is just a note.

```
  node A: revoked ✓     node B: still allowed ✕     node C: stale ✕
          └── a revoke that isn't convergent is a revoke that didn't happen
```

## 🔥  2 · The risk — named, not vague

| if this happens … | standard it maps to | un-synced |
|---|---|:--:|
| revoke that doesn't propagate | NIST AC-2 account mgmt | ✕ still acting |
| conflicting grants across nodes | OWASP Identity & Privilege | ✕ ambiguous |
| default-allow on missing record | fail-closed principle | ✕ open |
| "when was consent given/pulled?" | ISO 42001 / EU AI Act | ✕ no trail |

## ✅  3 · The solution — a CRDT with revoke-wins, fail-closed

```
  node A ─┐
  node B ─┼─▶ merge (revoke wins) ─▶ one convergent ConsentState ─▶ effective(rec, now, level)
  node C ─┘                                                          ┌─ ✓ (True, reason, granted_level)
                                                                     └─ ✕ (False, …) on missing / expired / revoked
         every change ──▶ hash-chained AuditLog
```

```python
from sf_consentsync import effective, revoke, ConsentRecord
ok, reason, level = effective(rec, now=t, required_level=2)   # fail-closed if rec is None
rec = revoke(rec, now=t)          # revoke-wins merge — converges on every node
```

No record, expired, or revoked anywhere → **denied everywhere**. Conflicts resolve the safe way by construction.

## 🔌  4 · Snaps into your stack

| you have | the one line |
|---|---|
| a permission check | `effective(rec, now, required_level)` |
| a revoke event | `revoke(rec, now)` |
| multiple nodes | CRDT merge (`wins`) — converges, no coordinator |
| a consent record | `ConsentRecord(...)` / `ConsentState` |
| an auditor | `sf_consentsync.audit` (hash-chained) |

## 🔬  Proof

```
 ✓ pip install sf-consentsync     imports out of the box, zero runtime dependencies
 ✓ real API                       effective · revoke · ConsentRecord · ConsentState · wins · audit
 ✓ fail-closed                    missing / expired / revoked → (False, reason, 0)
 ✓ convergent                     CRDT merge, revoke-wins — same answer on every node
 ✓ audit is tamper-evident        hash-chained change log
```

Satisfies NIST AC-2 and OWASP identity controls as running code. Apache‑2.0.
