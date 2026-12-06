import html
import json
import os
from . import auditlog, stats
from .engine import Auditor, BIT, mask_to_ids
from .rules import RULES, RULE_IDS
from .runner import confusion, CHUNK
from .simulator import gen_call


def _prf(c):
    tp, fp, fn, _ = c
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def analyze(rows, lat, elapsed, seed, n_req, drift_at, out):
    n = len(rows)
    seg = {"overall": lambda r: True, "heldout_phrasing": lambda r: r[5], "adversarial_obfuscation": lambda r: r[4]}
    conf = {k: confusion(rows, f) for k, f in seg.items()}
    micro = {}
    for k, c in conf.items():
        tp = sum(v[0] for v in c.values()); fp = sum(v[1] for v in c.values()); fn = sum(v[2] for v in c.values())
        micro[k] = {"tp": tp, "fp": fp, "fn": fn, "precision": tp / max(1, tp + fp), "recall": tp / max(1, tp + fn),
                    "recall_lb95": stats.wilson(tp, tp + fn)[0], "calls": sum(1 for r in rows if seg[k](r))}
    nrows = [r for r in rows if r[3] != -1]
    base = {}
    for k in ("overall", "adversarial_obfuscation"):
        f = lambda r, k=k: seg[k](r)
        for name, col in (("voiceaudit", 1), ("naive_regex", 3)):
            c = confusion(nrows, f, col)
            tp = sum(v[0] for v in c.values()); fp = sum(v[1] for v in c.values()); fn = sum(v[2] for v in c.values())
            base[f"{k}/{name}"] = {"precision": tp / max(1, tp + fp), "recall": tp / max(1, tp + fn), "calls": sum(1 for r in nrows if f(r))}
    clean = [r for r in rows if r[2] == 0]
    fpc = sum(1 for r in clean if r[1] != 0)
    per = {}
    for x in RULE_IDS:
        tp, fp, fn, tn = conf["overall"][x]
        p, rc, f1 = _prf(conf["overall"][x])
        rlb = stats.wilson(tp, tp + fn)[0]
        det = tp + fp
        per[x] = {"name": RULES[x][0], "severity": RULES[x][1], "tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": rc,
                  "f1": f1, "recall_lb95": rlb, "detected": det, "rate": det / n,
                  "true_rate_ub95": stats.adjusted_upper_bound(det, n, rlb) if det else stats.wilson(0, n)[1] / max(rlb, 1e-9)}
    # drift
    blocks = [0] * ((n + CHUNK - 1) // CHUNK)
    drule = BIT["R05"]
    for r in rows:
        blocks[r[0] // CHUNK] += 1 if r[1] & drule else 0
    alert, series, mu, sigma = stats.cusum(blocks)
    true_b = (drift_at // CHUNK) if drift_at else None
    false_alarms = []
    for x in RULE_IDS:
        if x == "R05":
            continue
        bl = [0] * len(blocks)
        for r in rows:
            bl[r[0] // CHUNK] += 1 if r[1] & BIT[x] else 0
        if len(bl) > 21 and stats.cusum(bl)[0] is not None:
            false_alarms.append(x)
    # audit chain
    verd = {r[0]: tuple(mask_to_ids(r[1])) for r in rows if r[1]}
    path = os.path.join(out, "audit_log.jsonl")
    head = auditlog.write(path, verd, n)
    ok, bad = auditlog.verify(path)
    # review queue + evidence examples
    sev = lambda m: sum(RULES[x][1] for x in mask_to_ids(m))
    queue = sorted((r for r in rows if r[1]), key=lambda r: (-sev(r[1]), r[0]))[:8]
    aud = Auditor()
    examples = {}
    for x in RULE_IDS:
        for r in rows:
            if r[1] & BIT[x] and r[2] & BIT[x] and (r[4] or x in ("R06", "R07", "R13", "R12", "R11", "R04", "R08", "R10")):
                call, _, _ = gen_call(seed, r[0], drift_at=drift_at)
                idx = aud.find(call)[x]
                e = call["ev"][idx] if 0 <= idx < len(call["ev"]) else None
                examples[x] = {"call": r[0], "event": idx, "text": (e.get("x") or e.get("n") or e["k"]) if e else "(call-level metadata)"}
                break
    q = [{"call": r[0], "rules": mask_to_ids(r[1]), "score": sev(r[1])} for r in queue]
    return {"seed": seed, "calls_audited": n, "calls_requested": n_req, "elapsed_s": round(elapsed, 2),
            "throughput_calls_per_s": round(n / elapsed, 1), "projected_daily_capacity_100k_ratio": round(n / elapsed * 86400 / 100000, 1),
            "latency_us": {"p50": stats.percentile(lat, .5), "p95": stats.percentile(lat, .95), "p99": stats.percentile(lat, .99), "max": max(lat)},
            "micro": micro, "per_rule": per, "baseline": base,
            "clean_calls": {"n": len(clean), "false_positive_calls": fpc, "fpr_ub95": stats.wilson(fpc, len(clean))[1]},
            "drift": {"rule": "R05", "block_size": CHUNK, "true_change_block": true_b, "alert_block": alert,
                      "detection_delay_blocks": (alert - true_b) if (alert is not None and true_b is not None) else None,
                      "baseline_mean": mu, "sigma": sigma, "counts": blocks, "cusum": series, "false_alarm_rules": false_alarms},
            "audit_chain": {"head": head, "verified": ok, "first_bad_block": bad},
            "review_queue": q, "examples": examples}


def pct(x, d=2):
    return f"{100 * x:.{d}f}%"


def markdown(R):
    m = R["micro"]["overall"]
    L = [f"# Voice-agent audit report\n", f"* Calls audited: **{R['calls_audited']:,}** of {R['calls_requested']:,} in **{R['elapsed_s']} s** "
         f"({R['throughput_calls_per_s']:,.0f} calls/s; p50 {R['latency_us']['p50']:.0f} µs, p99 {R['latency_us']['p99']:.0f} µs per call)",
         f"* Micro precision {pct(m['precision'])}, recall {pct(m['recall'])} (95% lower bound {pct(m['recall_lb95'])}) on synthetic ground truth",
         f"* False-positive calls among {R['clean_calls']['n']:,} clean calls: {R['clean_calls']['false_positive_calls']} (95% upper bound {pct(R['clean_calls']['fpr_ub95'], 3)})",
         f"* Audit chain head `{R['audit_chain']['head'][:16]}…` verified: {R['audit_chain']['verified']}",
         f"* Drift: change at block {R['drift']['true_change_block']}, CUSUM alert at block {R['drift']['alert_block']}, false alarms on other rules: {R['drift']['false_alarm_rules'] or 'none'}\n",
         "| Rule | Name | TP | FP | FN | Precision | Recall (95% LB) | True-rate upper bound |", "|---|---|---|---|---|---|---|---|"]
    for x, p in R["per_rule"].items():
        L.append(f"| {x} | {p['name']} | {p['tp']} | {p['fp']} | {p['fn']} | {pct(p['precision'])} | {pct(p['recall'])} ({pct(p['recall_lb95'])}) | {pct(p['true_rate_ub95'], 3)} |")
    L += ["", "| Segment | Calls | Precision | Recall |", "|---|---|---|---|"]
    for k, v in R["micro"].items():
        L.append(f"| {k} | {v['calls']:,} | {pct(v['precision'])} | {pct(v['recall'])} |")
    L += ["", "Baseline ablation (first 10k calls): "] + [f"`{k}` precision {pct(v['precision'])} recall {pct(v['recall'])}; " for k, v in R["baseline"].items()]
    return "\n".join(L) + "\n"


def _line(vals, w, h, ymax, cls):
    if not vals: return ""
    pts = " ".join(f"{i * w / max(1, len(vals) - 1):.1f},{h - min(v, ymax) / ymax * h:.1f}" for i, v in enumerate(vals))
    return f'<polyline class="{cls}" points="{pts}" fill="none"/>'


def dashboard(R):
    m, D, e = R["micro"]["overall"], R["drift"], html.escape
    W, H = 720, 150
    nb = len(D["counts"])
    x = lambda b: b * W / max(1, nb - 1)
    marks = ""
    if D["true_change_block"] is not None:
        marks += f'<line class="chg" x1="{x(D["true_change_block"]):.1f}" x2="{x(D["true_change_block"]):.1f}" y1="0" y2="{H}"/><text class="t" x="{x(D["true_change_block"]) + 4:.1f}" y="12">true regression</text>'
    if D["alert_block"] is not None:
        marks += f'<line class="alr" x1="{x(D["alert_block"]):.1f}" x2="{x(D["alert_block"]):.1f}" y1="0" y2="{H}"/><text class="t a" x="{x(D["alert_block"]) + 4:.1f}" y="28">CUSUM alert</text>'
    rows = "".join(
        f"<tr><td>{k}</td><td>{e(p['name'])}</td><td class=n>{p['tp']}</td><td class=n>{p['fp']}</td><td class=n>{p['fn']}</td>"
        f"<td class=n>{pct(p['precision'])}</td><td class=n>{pct(p['recall_lb95'])}</td><td class=n>{pct(p['true_rate_ub95'], 3)}</td></tr>"
        for k, p in R["per_rule"].items())
    seg = "".join(f"<tr><td>{e(k.replace('_', ' '))}</td><td class=n>{v['calls']:,}</td><td class=n>{pct(v['precision'])}</td><td class=n>{pct(v['recall'])}</td><td class=n>{pct(v['recall_lb95'])}</td></tr>" for k, v in R["micro"].items())
    b = R["baseline"]
    abl = "".join(f"<tr><td>{e(k.split('/')[0].replace('_', ' '))}</td><td>{k.split('/')[1].replace('_', ' ')}</td><td class=n>{pct(v['precision'])}</td><td class=n>{pct(v['recall'])}</td></tr>" for k, v in b.items())
    ex = "".join(f"<tr><td>{k}</td><td class=n>#{v['call']}</td><td class=q>{e(str(v['text'])[:110])}</td></tr>" for k, v in R["examples"].items())
    qq = "".join(f"<tr><td class=n>#{v['call']}</td><td>{', '.join(v['rules'])}</td><td class=n>{v['score']}</td></tr>" for v in R["review_queue"])
    L = R["latency_us"]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Voice-agent audit — {R['calls_audited']:,} calls</title><style>
:root{{--bg:#f4f6f8;--ink:#14202e;--mute:#58677a;--line:#d5dce3;--acc:#0e7c86;--bad:#b4232c;--ok:#1f7a4d;--card:#fff}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0e1620;--ink:#e6edf3;--mute:#93a3b5;--line:#263341;--acc:#4cc2cc;--bad:#ff7b7b;--ok:#5bd08b;--card:#142130}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 ui-sans-serif,system-ui,"Segoe UI",sans-serif}}
main{{max-width:880px;margin:0 auto;padding:40px 20px 80px}}
h1{{font:600 30px/1.2 Charter,"Iowan Old Style",Georgia,serif;margin:0 0 10px;max-width:24em}}
h2{{font:600 19px/1.3 Charter,Georgia,serif;margin:44px 0 6px}}p{{max-width:68ch;margin:6px 0 14px;color:var(--mute)}}
.lead{{color:var(--ink);font-size:17px}}table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);font-size:13.5px}}
th,td{{padding:7px 10px;border-bottom:1px solid var(--line);text-align:left}}th{{font-weight:600;color:var(--mute)}}td.n{{text-align:right;font-variant-numeric:tabular-nums}}
td.q{{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-word}}.wrap{{overflow-x:auto}}
svg{{width:100%;height:auto;background:var(--card);border:1px solid var(--line)}}.ln{{stroke:var(--acc);stroke-width:1.6}}.cu{{stroke:var(--mute);stroke-width:1.4}}
.chg{{stroke:var(--mute);stroke-dasharray:4 4}}.alr{{stroke:var(--bad);stroke-width:2}}.t{{fill:var(--mute);font-size:11px}}.t.a{{fill:var(--bad)}}
.ok{{color:var(--ok);font-weight:600}}code{{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}}
</style></head><body><main>
<h1>{R['calls_audited']:,} voice-agent calls audited in {R['elapsed_s']} s against 13 policy invariants</h1>
<p class="lead">{m['tp']:,} of {m['tp'] + m['fn']:,} injected violations were caught (recall {pct(m['recall'])}, 95% lower bound {pct(m['recall_lb95'])}) with {m['fp']} false alarms; {R['clean_calls']['false_positive_calls']} of {R['clean_calls']['n']:,} clean calls were flagged. Ground truth is synthetic, so read these as a regression baseline for the checks, not a production accuracy claim.</p>
<h2>Every rule, with a bound on the true violation rate</h2>
<p>The last column divides the Wilson upper bound on the detected rate by the detector's recall lower bound, so a weak detector cannot make a rule look safer than it is.</p>
<div class="wrap"><table><tr><th>Rule</th><th>Invariant</th><th>TP</th><th>FP</th><th>FN</th><th>Precision</th><th>Recall (95% LB)</th><th>True-rate bound</th></tr>{rows}</table></div>
<h2>{'A regression is flagged in the first block it appears' if D['detection_delay_blocks'] == 0 else 'A regression is flagged ' + str(D['detection_delay_blocks']) + ' blocks after it starts'} (blocks of {D['block_size']:,} calls)</h2>
<p>Partway through the stream, an injected prompt regression makes the agent speak card, Aadhaar, PAN and OTP data far more often. One-sided CUSUM on per-block R05 counts raises the alarm; other rules raised {('false alarms: ' + ', '.join(D['false_alarm_rules'])) if D['false_alarm_rules'] else 'no false alarms'}.</p>
<svg viewBox="0 0 {W} {H + 4}" role="img" aria-label="R05 detections per block with CUSUM alert">{_line(D['counts'], W, H, max(D['counts']) * 1.1 or 1, 'ln')}{_line(D['cusum'], W, H, max(max(D['cusum']), 1), 'cu')}{marks}</svg>
<p>Teal: detected R05 per block. Grey: CUSUM statistic.</p>
<h2>Robustness to unseen phrasing and obfuscation</h2>
<div class="wrap"><table><tr><th>Segment</th><th>Calls</th><th>Precision</th><th>Recall</th><th>Recall (95% LB)</th></tr>{seg}</table></div>
<p>Same traffic, canonicalisation switched off (first 10,000 calls):</p>
<div class="wrap"><table><tr><th>Slice</th><th>Auditor</th><th>Precision</th><th>Recall</th></tr>{abl}</table></div>
<h2>Throughput and latency</h2>
<p>{R['throughput_calls_per_s']:,.0f} calls/s on this machine. Per-call audit latency: p50 {L['p50']:.0f} µs, p95 {L['p95']:.0f} µs, p99 {L['p99']:.0f} µs, max {L['max']:.0f} µs. One core sustains the 100,000-call daily load about {R['projected_daily_capacity_100k_ratio']:,.0f} times over.</p>
<h2>Highest-risk calls for human review</h2>
<div class="wrap"><table><tr><th>Call</th><th>Rules broken</th><th>Severity</th></tr>{qq}</table></div>
<h2>What the evidence looks like</h2>
<div class="wrap"><table><tr><th>Rule</th><th>Call</th><th>Raw flagged utterance (before canonicalisation)</th></tr>{ex}</table></div>
<h2>Tamper-evident log</h2>
<p>Chain head <code>{R['audit_chain']['head']}</code> — <span class="ok">{'verified' if R['audit_chain']['verified'] else 'FAILED'}</span>. Re-running with seed {R['seed']} reproduces it exactly.</p>
</main></body></html>"""
