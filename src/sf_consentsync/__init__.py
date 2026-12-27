"""sf-consentsync â€” convergent, fail-closed consent synchronisation for the SmartFamily agent fleet.

Keeps "who may do what" in sync across nodes with a deterministic CRDT merge (LWW register ordered
by Lamport clock then origin node), fail-closed queries, and a signed hash-chained audit. Plugs into
the IAIso Layer 0 governor as the consent source of truth; runs standalone anywhere.
"""
from .state import ConsentRecord, ConsentState, effective, wins, revoke
from .audit import AuditLog

__all__ = ["ConsentRecord", "ConsentState", "effective", "wins", "revoke", "AuditLog"]
__version__ = "0.1.1"
