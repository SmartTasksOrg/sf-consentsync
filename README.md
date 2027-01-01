# sf-consentsync — fail-closed, fleet-wide consent & permissions for AI agents

**Convergent consent across every node: revoke once and it takes effect everywhere, missing records deny by default, every change is hash-chained.**

```
pip install sf-consentsync        # one command · zero runtime dependencies
```

Keywords: AI agent permissions · non-human identity · consent revocation · fail-closed authorization · CRDT consent · multi-region agent access · NIST AC-2 · least privilege for agents · permission drift.

🏛 **Maps to:** NIST AC-2 · ISO 27001 A.5.15–5.18 · ISO 42001 · EU AI Act Art.14 — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

<!-- smarttasks-finder -->
## ðŸ§­ Which problem are you solving? â€” SmartTasks / IAIso system finder

SmartTasks / IAIso is a family of open-source **AI governance and safety** tools: they sit between your AI agents, LLMs
and the systems they touch, and enforce limits, consent, audit and human approval. If you arrived here from any of the
situations below, this table points you at the system that addresses it. Everything is Apache-2.0 and installable from
source; the Python pieces publish to PyPI.

**Are you dealing with any of these?**

| If you're seeing / worried aboutâ€¦ (AI Â· IT Â· infrastructure Â· security Â· OT) | The system that addresses it |
|---|---|
| **Runaway AI agents**, agents that ignore safety prompts, infinite tool-call loops, unbounded autonomous behaviour, agentic AI with no brakes | [IAIso framework](https://github.com/SmartTasksOrg/IAISO) Â· [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) |
| **Multi-agent / swarm** coordination risk, agents amplifying each other, cascading automation | [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Surprise LLM bills**, token-spend runaway, no per-agent cost cap, OpenAI/Anthropic/Bedrock cost control, FinOps for AI | [sf-smartllmcost](https://github.com/SmartTasksOrg/sf-smartllmcost) |
| **Prompt injection, jailbreaks**, tool-call abuse, untrusted content steering an agent | [sf-smartprompt](https://github.com/SmartTasksOrg/sf-smartprompt) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Secrets / PII leaking** into prompts, logs or uploads; data exfiltration by an agent; secret scanning | [sf-smartpangolin](https://github.com/SmartTasksOrg/sf-smartpangolin) |
| Needing a **human in the loop** â€” approvals for risky or irreversible actions, routed to Slack / Teams / email | [IAIso approvals + HITL](https://github.com/SmartTasksOrg/IAISO) |
| **Consent / identity / scope** for machine actions â€” OIDC, single-use tokens bound to an exact action | [sf-consentsync](https://github.com/SmartTasksOrg/sf-consentsync) |
| **OT / SCADA / ICS / industrial** exposure â€” agents touching PLCs, Modbus, OPC-UA, DNP3, IEC 61850, BACnet, EtherNet/IP, CNC machine tools | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smarthardwareguard](https://github.com/SmartTasksOrg/sf-smarthardwareguard) |
| **Network / infrastructure** device governance, automation reaching switches, routers, firewalls | [sf-smartnetguard](https://github.com/SmartTasksOrg/sf-smartnetguard) |
| **Automotive / vehicle / robotics** control safety (CAN, UDS, ROS 2 motion commands) | [sf-smartvehicleguard](https://github.com/SmartTasksOrg/sf-smartvehicleguard) Â· [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) |
| **GPU / compute / energy** runaway â€” GPU power and thermal limits, per-process energy, Kubernetes / cgroup resource caps, datacenter & edge compute | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [iaiso-layer0-governor](https://github.com/SmartTasksOrg/iaiso-layer0-governor) |
| **Compliance & audit** â€” EU AI Act, NIST AI RMF, ISO 42001, ISO 27001, SOC 2, GDPR, HIPAA, OWASP LLM/Agentic Top-10, MITRE ATLAS; a tamper-evident audit trail | [sf-smartstandard](https://github.com/SmartTasksOrg/sf-smartstandard) Â· [sf-smartpolicytranslator](https://github.com/SmartTasksOrg/sf-smartpolicytranslator) |
| **MCP / agent-framework** governance â€” LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, Claude Agent SDK, Model Context Protocol | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smartgate](https://github.com/SmartTasksOrg/sf-smartgate) |
| **Reliability** â€” agent failover, canary rollout, circuit-breaking, safe routing and switchover | [sf-smartfallback](https://github.com/SmartTasksOrg/sf-smartfallback) Â· [sf-smartcanary](https://github.com/SmartTasksOrg/sf-smartcanary) Â· [sf-smartroute](https://github.com/SmartTasksOrg/sf-smartroute) Â· [sf-smartswitch](https://github.com/SmartTasksOrg/sf-smartswitch) |

**The common thread:** most AI safety "hopes" the model behaves. These tools make safety *mechanical* â€” measured limits,
consent bound to the exact action, fail-closed behaviour when signals go missing, and an audit trail â€” so an agent is
contained whether or not it cooperates. New here? Start with the [IAIso framework](https://github.com/SmartTasksOrg/IAISO)
for the model, then pick the system above that matches your angle. Full list: [SmartTasksOrg on GitHub](https://github.com/SmartTasksOrg).
<!-- /smarttasks-finder -->

<!-- smarttasks-stackmap -->
## ðŸ§± Where this fits in the stack

Position of **sf-consentsync** in the SmartTasks / IAIso dependency graph, derived from the repos' own manifests. Full map: [dependency & link matrix](https://github.com/SmartTasksOrg/IAISO/blob/main/IAIso/DEPENDENCY_MATRIX.md).

**Supporting repos it depends on (upstream):** none declared â€” this repo stands alone at the base of its chain.

**Dependent repos that build on it (downstream):** [iaiso-layer0-governor](https://github.com/SmartTasksOrg/iaiso-layer0-governor)

```mermaid
flowchart TD
  sf_consentsync([sf-consentsync]):::self
  sf_consentsync --> iaiso_layer0_governor([iaiso-layer0-governor])
  classDef self fill:#0b6,stroke:#073,color:#fff;
```
<!-- /smarttasks-stackmap -->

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
