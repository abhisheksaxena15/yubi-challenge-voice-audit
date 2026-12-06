"""Streaming audit pipeline: generates traffic, audits every call, aggregates ground-truth confusion."""
import multiprocessing as mp
import os
import time
from .engine import Auditor, BIT
from .normalize import naive
from .rules import RULE_IDS
from .simulator import gen_call

CHUNK = 1000


def _work(args):
    seed, lo, hi, drift_at, naive_upto = args
    a, nb = Auditor(), Auditor(naive)
    from time import perf_counter
    rows, lat = [], []
    for i in range(lo, hi):
        call, labels, meta = gen_call(seed, i, drift_at=drift_at)
        t = perf_counter()
        m = a.mask(call)
        lat.append((perf_counter() - t) * 1e6)
        lm = 0
        for x in labels:
            lm |= BIT[x]
        rows.append((i, m, lm, nb.mask(call) if i < naive_upto else -1, meta["adv"], meta["bank"] == "B"))
    return rows, lat


def run(n, seed, drift_at=None, workers=None, budget=150.0, naive_upto=10_000):
    workers = workers or os.cpu_count() or 1
    jobs = [(seed, lo, min(n, lo + CHUNK), drift_at, naive_upto) for lo in range(0, n, CHUNK)]
    t0, deadline, rows, lat = time.time(), time.time() + budget, [], []
    if workers == 1:
        it = (_work(j) for j in jobs)
        pool = None
    else:
        pool = mp.Pool(workers)
        it = pool.imap(_work, jobs)
    for r, l in it:
        rows += r
        lat += l
        if time.time() > deadline:
            break
    if pool:
        pool.terminate()
    return rows, lat, time.time() - t0


def confusion(rows, pick=lambda r: True, detected=1):
    out = {x: [0, 0, 0, 0] for x in RULE_IDS}  # TP FP FN TN
    for r in rows:
        if not pick(r):
            continue
        det, lab = r[detected], r[2]
        for x in RULE_IDS:
            b = BIT[x]
            d, l = bool(det & b), bool(lab & b)
            out[x][0 if d and l else 1 if d else 2 if l else 3] += 1
    return out
