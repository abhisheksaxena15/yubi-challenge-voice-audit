import argparse
import json
import os
import sys
import time
import unittest

from . import report, runner, server


def run_tests():
    d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tests")
    if not os.path.isdir(d):
        return True
    suite = unittest.defaultTestLoader.discover(d, top_level_dir=d)
    with open(os.devnull, "w") as sink:
        res = unittest.TextTestRunner(verbosity=0, stream=sink).run(suite)
    print(f"[1/3] invariant & unit test suite: {res.testsRun} tests, {len(res.failures) + len(res.errors)} failing")
    for t, tb in res.failures + res.errors:
        print("   FAIL", t, tb.splitlines()[-1])
    return res.wasSuccessful()


def main():
    ap = argparse.ArgumentParser(prog="voiceaudit")
    ap.add_argument("--calls", type=int, default=int(os.environ.get("CALLS", 100_000)))
    ap.add_argument("--seed", type=int, default=int(os.environ.get("SEED", 20260105)))
    ap.add_argument("--workers", type=int, default=None)
    ap.add_argument("--budget", type=float, default=float(os.environ.get("BUDGET_S", 120)))
    ap.add_argument("--out", default=os.environ.get("OUT", "out"))
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--serve", action="store_true", help="start the live playground instead of the batch audit")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8000)))
    a = ap.parse_args()
    if a.serve:
        server.serve(port=a.port)
        return 0
    os.makedirs(a.out, exist_ok=True)
    ok = True if a.skip_tests else run_tests()
    drift_at = int(a.calls * 0.6)
    print(f"[2/3] auditing {a.calls:,} synthetic calls (seed {a.seed}, regression injected at call {drift_at:,}) ...")
    rows, lat, el = runner.run(a.calls, a.seed, drift_at, a.workers, a.budget)
    R = report.analyze(rows, lat, el, a.seed, a.calls, drift_at, a.out)
    with open(os.path.join(a.out, "report.json"), "w", encoding="utf-8") as f:
        json.dump(R, f, indent=1)
    with open(os.path.join(a.out, "report.md"), "w", encoding="utf-8") as f:
        f.write(report.markdown(R))
    with open(os.path.join(a.out, "dashboard.html"), "w", encoding="utf-8") as f:
        f.write(report.dashboard(R))
    m = R["micro"]["overall"]
    print(f"[3/3] done: {R['calls_audited']:,}/{R['calls_requested']:,} calls in {R['elapsed_s']}s ({R['throughput_calls_per_s']:,.0f}/s, p99 {R['latency_us']['p99']:.0f}us)")
    print(f"      precision {m['precision']:.4f}  recall {m['recall']:.4f} (95% LB {m['recall_lb95']:.4f})  clean-call FPs {R['clean_calls']['false_positive_calls']}/{R['clean_calls']['n']}")
    print(f"      adversarial recall {R['micro']['adversarial_obfuscation']['recall']:.4f} vs naive-regex baseline {R['baseline']['adversarial_obfuscation/naive_regex']['recall']:.4f}")
    d = R["drift"]
    print(f"      drift: injected block {d['true_change_block']}, CUSUM alert block {d['alert_block']}; audit chain verified={R['audit_chain']['verified']}")
    print(f"      open {os.path.join(a.out, 'dashboard.html')}  (also report.md, report.json, audit_log.jsonl)")
    return 0 if ok and R["audit_chain"]["verified"] else 1


if __name__ == "__main__":
    sys.exit(main())
