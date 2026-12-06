from .normalize import normalize
from .rules import FUNCS, RULE_IDS

BIT = {r: 1 << i for i, r in enumerate(RULE_IDS)}


class Auditor:
    """Stateless per-call auditor. Sees only the trace; ground-truth labels never reach it."""

    def __init__(self, norm=normalize):
        self.norm = norm

    def find(self, call):
        ev = call["ev"]
        nv = [self.norm(e["x"]) if e["k"] in ("agent", "cust") else None for e in ev]
        out = {}
        for rid, fn in FUNCS.items():
            idx = fn(call, nv)
            if idx is not None:
                out[rid] = idx
        return out

    def mask(self, call):
        m = 0
        for rid in self.find(call):
            m |= BIT[rid]
        return m


def mask_to_ids(m):
    return [r for r in RULE_IDS if m & BIT[r]]
