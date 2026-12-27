"""HMAC-SHA256 signed, hash-chained audit log for consent sync events (the SmartFamily audit pattern).

Every merge/put/revoke is recorded with a monotonic seq, the previous event's hash, and an HMAC
signature over the canonical body. verify() recomputes the chain and MACs, so any tamper is detected.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@dataclass
class AuditLog:
    secret: bytes
    events: list = field(default_factory=list)

    def _sign(self, payload: dict) -> str:
        return hmac.new(self.secret, _canon(payload).encode("utf-8"), hashlib.sha256).hexdigest()

    def append(self, kind: str, data: dict, now: float | None = None) -> dict:
        prev = self.events[-1]["hash"] if self.events else "0" * 64
        body = {
            "seq": len(self.events),
            "ts": now if now is not None else time.time(),
            "kind": kind,
            "data": data,
            "prev_hash": prev,
        }
        body["sig"] = self._sign(body)
        body["hash"] = hashlib.sha256((prev + body["sig"]).encode("utf-8")).hexdigest()
        self.events.append(body)
        return body

    def verify(self) -> bool:
        prev = "0" * 64
        for e in self.events:
            check = {k: e[k] for k in ("seq", "ts", "kind", "data", "prev_hash")}
            if e["prev_hash"] != prev:
                return False
            if not hmac.compare_digest(e["sig"], self._sign(check)):
                return False
            if e["hash"] != hashlib.sha256((prev + e["sig"]).encode("utf-8")).hexdigest():
                return False
            prev = e["hash"]
        return True
