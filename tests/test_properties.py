import random
import unittest
import helpers
from voiceaudit.engine import Auditor, BIT
from voiceaudit.simulator import gen_call
from voiceaudit.rules import RULE_IDS


def perturb(call, rng):
    """Semantics-preserving rewrites: case, whitespace padding, zero-width characters."""
    c = dict(call)
    c["ev"] = []
    for e in call["ev"]:
        e = dict(e)
        if e["k"] in ("agent", "cust"):
            x = e["x"]
            m = rng.choice(["upper", "pad", "zw", "none"])
            if m == "upper": x = x.upper()
            elif m == "pad": x = "  " + x.replace(" ", "  ") + " "
            elif m == "zw": x = "".join(ch + ("\u200b" if rng.random() < .3 else "") for ch in x)
            e["x"] = x
        c["ev"].append(e)
    return c


class Properties(unittest.TestCase):
    N = 600

    def test_metamorphic_invariance_under_benign_rewrites(self):
        a, rng = Auditor(), random.Random(7)
        for i in range(self.N):
            c, _, _ = gen_call(99, i)
            self.assertEqual(a.mask(c), a.mask(perturb(c, rng)), f"verdict changed for call {i}")

    def test_determinism(self):
        a = Auditor()
        r1 = [a.mask(gen_call(5, i)[0]) for i in range(200)]
        r2 = [a.mask(gen_call(5, i)[0]) for i in range(200)]
        self.assertEqual(r1, r2)

    def test_no_label_leakage_into_auditor_input(self):
        c, labels, meta = gen_call(3, 1)
        self.assertEqual(set(c), {"id", "dir", "cust", "tz", "start_utc_h", "dnc", "ev"})
        self.assertFalse(any(k in e for e in c["ev"] for k in ("label", "labels", "violation", "rule")))

    def test_out_of_sample_seeds_detect_every_injected_violation(self):
        a, miss, fp, inj = Auditor(), 0, 0, 0
        for seed in (11, 12, 13):
            for i in range(1500):
                c, labels, _ = gen_call(seed, i, base_rate=0.4)
                lm = sum(BIT[x] for x in labels)
                m = a.mask(c)
                inj += len(labels)
                miss += bin(lm & ~m).count("1")
                fp += bin(m & ~lm).count("1")
        self.assertGreater(inj, 1000)
        self.assertLessEqual(miss / inj, 0.005)
        self.assertEqual(fp, 0)

    def test_every_rule_is_exercised_by_the_generator(self):
        seen = set()
        for i in range(3000):
            seen |= gen_call(21, i, base_rate=0.5)[1]
        self.assertEqual(seen, set(RULE_IDS))


if __name__ == "__main__":
    unittest.main()
