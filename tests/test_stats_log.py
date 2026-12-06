import json, os, random, tempfile, unittest
import helpers  # noqa: F401
from voiceaudit import auditlog, stats


class Stats(unittest.TestCase):
    def test_wilson_bounds(self):
        lo, hi = stats.wilson(0, 3000)
        self.assertAlmostEqual(lo, 0.0, places=9)
        self.assertLess(hi, 0.0015)           # ~ "rule of three": 3/3000 = 0.001
        lo, hi = stats.wilson(50, 100)
        self.assertLess(lo, 0.5 < hi)

    def test_cusum_detects_shift_and_stays_quiet_otherwise(self):
        rng = random.Random(1)
        quiet = [rng.gauss(10, 3) for _ in range(80)]
        self.assertIsNone(stats.cusum(quiet)[0])
        shifted = quiet[:50] + [rng.gauss(30, 3) for _ in range(30)]
        a = stats.cusum(shifted)[0]
        self.assertIsNotNone(a)
        self.assertLessEqual(a - 50, 2)


def _w(path, text):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


class AuditLog(unittest.TestCase):
    def test_chain_verifies_and_detects_tampering(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "log.jsonl")
        verd = {5: ("R05",), 1500: ("R01", "R09"), 2999: ("R13",)}
        auditlog.write(p, verd, 3000)
        self.assertEqual(auditlog.verify(p), (True, None))
        with open(p, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        # edit a verdict
        t = [json.loads(l) for l in lines]
        t[0]["rules"] = ["R01"]
        _w(p, "\n".join(json.dumps(x) for x in t) + "\n")
        self.assertFalse(auditlog.verify(p)[0])
        # delete a verdict
        _w(p, "\n".join(l for l in lines if '"call": 1500' not in l) + "\n")
        self.assertFalse(auditlog.verify(p)[0])
        # insert a forged verdict
        forged = lines[:1] + [json.dumps({"call": 7, "rules": ["R05"]})] + lines[1:]
        _w(p, "\n".join(forged) + "\n")
        self.assertFalse(auditlog.verify(p)[0])


if __name__ == "__main__":
    unittest.main()
