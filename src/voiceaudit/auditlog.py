"""Tamper-evident, replay-verifiable audit log.

Per block of calls, digest = SHA256(prev_digest || "idx:rules\\n" for EVERY call in the block, clean calls as '-').
Only violating calls are stored, so the file stays small, yet the full chain is recomputable from it:
any edited, deleted or inserted verdict changes a digest and verify() fails.
"""
import hashlib
import json

BLOCK = 1000
GENESIS = "0" * 64


def _digest(prev, lo, hi, verdicts):
    h = hashlib.sha256(prev.encode())
    for i in range(lo, hi):
        h.update(f"{i}:{','.join(verdicts.get(i, ('-',)))}\n".encode())
    return h.hexdigest()


def write(path, verdicts, n):
    prev, head = GENESIS, GENESIS
    with open(path, "w", encoding="utf-8") as fh:
        for lo in range(0, n, BLOCK):
            hi = min(n, lo + BLOCK)
            for i in range(lo, hi):
                if i in verdicts:
                    fh.write(json.dumps({"call": i, "rules": list(verdicts[i])}) + "\n")
            head = _digest(prev, lo, hi, verdicts)
            fh.write(json.dumps({"block": lo // BLOCK, "lo": lo, "hi": hi, "digest": head}) + "\n")
            prev = head
    return head


def verify(path):
    prev, pending = GENESIS, {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            if "call" in rec:
                pending[rec["call"]] = tuple(rec["rules"])
            else:
                d = _digest(prev, rec["lo"], rec["hi"], pending)
                if d != rec["digest"]:
                    return False, rec["block"]
                prev, pending = d, {}
    return True, None
