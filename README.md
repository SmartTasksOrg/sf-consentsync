# sf-consentsync — fail-closed, fleet-wide consent & permissions for AI agents

**Convergent consent across every node: revoke once and it takes effect everywhere, missing records deny by default, every change is hash-chained.**

```
pip install sf-consentsync        # one command · zero runtime dependencies
```

Keywords: AI agent permissions · non-human identity · consent revocation · fail-closed authorization · CRDT consent · multi-region agent access · NIST AC-2 · least privilege for agents · permission drift.

🏛 **Maps to:** NIST AC-2 · ISO 27001 A.5.15–5.18 · ISO 42001 · EU AI Act Art.14 — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

## 🔎 Symptoms you may be seeing

- You **revoked an agent's access, but it kept acting** on another node or region.
- Permissions **disagree across nodes** — allowed here, denied there.
- A **missing permission record defaults to allow**, so agents act when they shouldn't.
- An agent **used access beyond what it was granted**.
- You **can't show when consent was given or pulled** for an audit.

## 👥 Who this is for

IAM and identity teams managing non-human / agent identities · platform teams running agents across regions · privacy & data-protection · anyone implementing least privilege for autonomous software.

## ⚠️  The problem

Permissions live in several places and agree in none. You revoke on one node; two others never got the memo and keep acting. A "revoked" that isn't instant and everywhere is just a note.

```
  node A: revoked ✓     node B: still allowed ✕     node C: stale ✕
          └── a revoke that isn't convergent is a revoke that didn't happen
```

## 🔥  The risk

| if this happens … | standard | un-synced |
|---|---|:--:|
| revoke that doesn't propagate | NIST AC-2 | ✕ still acting |
| conflicting grants across nodes | OWASP Identity & Privilege | ✕ ambiguous |
| default-allow on missing record | fail-closed principle | ✕ open |
| "when was consent given/pulled?" | ISO 42001 / EU AI Act | ✕ no trail |

## ✅  The solution — a CRDT with revoke-wins, fail-closed

```
  node A ─┐
  node B ─┼─▶ merge (revoke wins) ─▶ one convergent state ─▶ effective(rec, now, level)
  node C ─┘                                                   ┌─ ✓ (True, 'granted', n)
                                                              └─ ✕ (False, 'unknown'|'revoked'|'insufficient_level', 0)
```

```python
from sf_consentsync import effective, revoke, ConsentRecord
ok, reason, level = effective(rec, now=t, required_level=2)   # None rec -> fail-closed
rec = revoke(rec, lamport, origin_node)                       # revoke-wins; converges everywhere
```

## 🔌  Snaps into your stack

| you have | the one line |
|---|---|
| a permission check | `effective(rec, now, required_level)` |
| a revoke event | `revoke(rec, lamport, node)` |
| multiple nodes | CRDT merge — converges, no coordinator |
| an auditor | `sf_consentsync.audit` (hash-chained) |

## ▶  Reproduce *your* symptom in 60 seconds

```
python -m pytest tests/test_symptoms.py -q
python tests/test_symptoms.py
```

## 🔬  Proof

```
 ✓ zero runtime dependencies    installs & imports out of the box
 ✓ fail-closed                  missing / expired / revoked / under-scoped → (False, reason, 0)
 ✓ convergent                   revoke-wins CRDT merge — same answer on every node
 ✓ symptom tests pass           real effective()/revoke() on the exact failures above
```

## 🧩 The rest of the stack — this is one control; the family is the moat

| the gap this package doesn't close alone | the sibling that does |
|---|---|
| prove the identity behind the consent | **sf-smarthardwareguard** |
| authorize the specific action | **sf-smartdelegate** |
| one signed, canonical status record | **sf-smartagency** |
| gate the action itself | **sf-smartgate** |

Closure is a property of the **stack** (24 installable packages + `iaiso-layer0-governor`, the out-of-process Layer-0 enforcer) plus the infra you run (egress proxy, the hypervisor/KVM host) — not of any single package.

Implements the NIST AC-2 and OWASP identity controls control as running code; closing that threat is a stack property (see the stack section above), given the egress/hypervisor anchors you run. Apache-2.0.

<!-- smarttasks-funding -->
## Supporting this work

Open-source work from **[SmartTasks.Cloud](https://smarttasks.cloud)**. We give back about 80% of
what we learn building SmartTasks - the vetted registry, [IAIso](https://github.com/SmartTasksOrg/IAISO)
and SmartFabric - as free, open tools, and we're for keeping a **human in the loop (HITL)**. Two ways
to keep it going:

- **[Fund the work](https://smarttasks.cloud/open-source)** - one-time or monthly, any amount helps
  keep these tools free. Already a monthly supporter? [Manage it here](https://smarttasks.cloud/open-source/manage).
- **[Rep the crew that keeps a human in the loop](https://smarttasks.cloud/shop)** - HITL merch
  (print-on-demand, U.S. shipping). The badge; the mission is the point.

Prefer not to spend anything? Sign up for updates on the same page - and share the work.
