"""Statistical guarantees: Wilson intervals, recall-adjusted violation bounds, CUSUM drift detection."""
import math


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 1.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def adjusted_upper_bound(detected, n_calls, recall_lb):
    """Upper 95% bound on the TRUE violation rate given detections and a lower bound on detector recall."""
    _, up = wilson(detected, n_calls)
    return min(1.0, up / max(recall_lb, 1e-9))


def cusum(blocks, warmup=20, k=0.5, h=6.0):
    """One-sided upward CUSUM on per-block counts. Returns (alert_block|None, statistic series, mu, sigma)."""
    base = blocks[:warmup]
    mu = sum(base) / len(base)
    var = sum((x - mu) ** 2 for x in base) / max(1, len(base) - 1)
    sigma = max(math.sqrt(var), math.sqrt(max(mu, 1.0)) * 0.7)
    s, series, alert = 0.0, [], None
    for i, x in enumerate(blocks):
        s = max(0.0, s + (x - mu) / sigma - k) if i >= warmup else 0.0
        series.append(s)
        if alert is None and s > h:
            alert = i
    return alert, series, mu, sigma


def percentile(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else 0.0
