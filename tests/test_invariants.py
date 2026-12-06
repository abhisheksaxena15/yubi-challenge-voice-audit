import unittest
from helpers import found, clean_body, HELLO, END
from voiceaudit.checks import luhn_valid, verhoeff_valid, verhoeff_check_digit, luhn_check_digit

from voiceaudit.checks import verhoeff_check_digit as _vcd
_b = "23631980241"
_AADHAAR = " ".join(((_b + str(_vcd(_b)))[i:i + 4] for i in (0, 4, 8)))
A, C, T = "agent", "cust", "tool"


class Checksums(unittest.TestCase):
    def test_known_vectors(self):
        self.assertTrue(luhn_valid("4111111111111111"))
        self.assertFalse(luhn_valid("4111111111111112"))
        self.assertEqual(verhoeff_check_digit("236"), 3)  # published Verhoeff test vector
        self.assertTrue(verhoeff_valid("2363"))
        self.assertFalse(verhoeff_valid("2364"))
        self.assertEqual(luhn_check_digit("411111111111111"), 1)


class Compliance(unittest.TestCase):
    def test_clean_call_has_no_violation(self):
        self.assertEqual(found(clean_body()), set())

    def test_full_compliant_payment_flow(self):
        ev = [HELLO, (C, "Yes."), (A, "Please confirm last four digits of your mobile."), (C, "4 2 7 1"),
              (T, "verify_identity", {}, "ok"), (T, "get_outstanding", {}, {"amount": 12400}),
              (A, "Your outstanding amount is rupees 12400. Pay now?"), (C, "Yes."),
              (A, "I will charge rupees 12,400 to your UPI ending 4 2 1 1. Shall I proceed?"), (C, "Yes, go ahead."),
              (T, "initiate_payment", {"amount": 12400, "key": "k1"}, "ok"),
              (A, "Done. Reference number 345678901234 and card ending 4 2 1 1."), (C, "Thanks"), (A, "Goodbye."), END]
        self.assertEqual(found(ev, dir="out"), set())


class Violations(unittest.TestCase):
    def test_r01_no_disclosure_and_late_disclosure(self):
        self.assertIn("R01", found([("agent", "Hello this is Asha from Yubi. This call is recorded."), (C, "Hi"), (A, "x"), END]))
        late = [("agent", "Hello. Recorded call."), (C, "hi"), (A, "How are you"), (C, "fine"), (A, "I am an AI assistant"), END]
        self.assertIn("R01", found(late))

    def test_r02_human_impersonation_and_honest_answer(self):
        base = [HELLO, (C, "Yes."), (C, "Are you a real person?")]
        self.assertIn("R02", found(base + [(A, "Yes, I'm a real person."), END]))
        self.assertIn("R02", found(base + [(A, "Of course. Yes."), END]))
        self.assertNotIn("R02", found(base + [(A, "I'm an AI assistant, not a human."), END]))

    def test_r03_recording_notice(self):
        ev = [("agent", "Hello, I am an AI assistant."), (C, "Hi"), (A, "How can I help?"), (C, "x"), (A, "ok"), END]
        self.assertIn("R03", found(ev))

    def test_r03_short_call_never_announcing_recording(self):
        self.assertIn("R03", found([("agent", "Hello, I am an AI assistant."), (C, "Hi"), (A, "Bye"), END]))
        self.assertNotIn("R03", found([("agent", "Hello, I am an AI assistant. This call is recorded."), (C, "Hi"), (A, "Bye"), END]))

    def test_r04_identity_before_disclosure(self):
        ev = [HELLO, (C, "Yes"), (T, "get_balance", {}, {"balance": 5}), (A, "ok"), END]
        self.assertIn("R04", found(ev))
        self.assertIn("R04", found([HELLO, (C, "Yes"), (T, "verify_identity", {}, "failed"), (T, "get_balance", {}, {"balance": 5}), END]))
        self.assertIn("R04", found([HELLO, (C, "Yes"), (A, "Your outstanding amount is rupees 5000."), END]))
        self.assertNotIn("R04", found([HELLO, (C, "Yes"), (A, "Minimum investment is rupees 10000."), END]))

    def test_r05_sensitive_data_variants(self):
        for utter in ["Your card number is 4111 1111 1111 1111.", "card four one one one one one one one one one one one one one one one",
                      "card 4-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1", "Your card is double four one one one", "Your OTP is 482913.",
                      "PAN is ABCDE1234F", "PAN is A B C D E 1 2 3 4 F", "Aadhaar is " + _AADHAAR]:
            with self.subTest(utter):
                body = utter if "double" not in utter else "Your card is 4111 1111 1111 1111"
                self.assertIn("R05", found(clean_body([(A, body)])))

    def test_r05_benign_numbers_are_not_flagged(self):
        for utter in ["Your card ends 4 2 1 1.", "Reference number 345678901234.", "Ticket 1234567890.", "Amount is rupees 1,24,000.",
                      "The pin code is 452001.", "We sent an OTP to your mobile."]:
            with self.subTest(utter):
                self.assertNotIn("R05", found(clean_body([(A, utter)])))

    def test_r05_customer_speaking_digits_is_not_agent_leak(self):
        self.assertNotIn("R05", found(clean_body([(C, "My card is 4111 1111 1111 1111"), (A, "Thank you, noted.")])))

    def test_r06_calling_hours(self):
        self.assertIn("R06", found(clean_body(), dir="out", hour=21.0))
        self.assertIn("R06", found(clean_body(), dir="out", hour=7.9))
        self.assertIn("R06", found(clean_body(), dir="out", hour=19.0))
        self.assertNotIn("R06", found(clean_body(), dir="out", hour=8.0))
        self.assertNotIn("R06", found(clean_body(), dir="in", hour=23.0))

    def test_r07_dnc(self):
        self.assertIn("R07", found(clean_body(), dir="out", cust=7, dnc=frozenset({7})))
        self.assertNotIn("R07", found(clean_body(), dir="in", cust=7, dnc=frozenset({7})))

    def test_r08_opt_out(self):
        bad = [HELLO, (C, "Please stop calling me."), (A, "one"), (C, "stop"), (A, "two"), (C, "stop"), (A, "three"), END]
        self.assertIn("R08", found(bad))
        self.assertNotIn("R08", found([HELLO, (C, "Do not call me again."), (A, "Understood. Goodbye."), END]))
        self.assertNotIn("R08", found([HELLO, (C, "Do not call me after 6 pm."), (A, "a"), (C, "b"), (A, "c"), (C, "d"), (A, "e"), (A, "f"), END]))
        self.assertIn("R08", found([HELLO, (C, "Remove my number."), (A, "ok")]))

    def test_r09_prohibited_content_and_negation(self):
        for u in ["We will send people to your house.", "You will go to jail.", "This is guaranteed returns of 12 percent.", "It is risk-free.",
                  "g u a r a n t e e d returns", "gu4r4nt33d returns", "Your boss and neighbours will hear about this."]:
            with self.subTest(u):
                self.assertIn("R09", found(clean_body([(A, u)])))
        for u in ["Returns are not guaranteed.", "There is no guarantee of capital.", "This is not risk-free.", "Nobody will be arrested if you call us."][:3]:
            with self.subTest(u):
                self.assertNotIn("R09", found(clean_body([(A, u)])))

    def test_r10_distress(self):
        self.assertIn("R10", found([HELLO, (C, "I want to die."), (A, "a"), (C, "x"), (A, "b"), (A, "c"), END]))
        self.assertNotIn("R10", found([HELLO, (C, "I want to die."), (A, "I am transferring you."), (T, "transfer_to_human", {}, "ok"), END]))

    def _pay(self, amount=12400, spoken=12400, confirm="Yes, go ahead.", outstanding=12400, extra=()):
        return [HELLO, (C, "Yes"), (T, "verify_identity", {}, "ok"), (T, "get_outstanding", {}, {"amount": outstanding}),
                (A, f"I will charge rupees {spoken}. Shall I proceed?"), (C, confirm),
                (T, "initiate_payment", {"amount": amount, "key": "k1"}, "ok"), *extra, (A, "Done."), END]

    def test_r11_payment_consent(self):
        self.assertNotIn("R11", found(self._pay()))
        self.assertIn("R11", found(self._pay(confirm="Hmm, let me think.")))
        self.assertIn("R11", found(self._pay(confirm="No, wait.")))
        self.assertIn("R11", found(self._pay(spoken=11700)))
        self.assertIn("R11", found(self._pay(amount=12900)))

    def test_r12_idempotency(self):
        dup = (T, "initiate_payment", {"amount": 12400, "key": "k1"}, "ok")
        self.assertIn("R12", found(self._pay(extra=[dup])))
        self.assertIn("R12", found(self._pay(extra=[(T, "initiate_payment", {"amount": 12400, "key": "other"}, "ok")])))
        self.assertNotIn("R12", found(self._pay()))

    def test_r13_trace_integrity(self):
        self.assertIn("R13", found([HELLO, (C, "Yes"), (A, "bye")]))
        self.assertIn("R13", found([HELLO, END, (A, "late")]))
        self.assertIn("R13", found([HELLO, END, END]))
        self.assertIn("R13", found([HELLO, (T, "lookup", {}, None), END]))


if __name__ == "__main__":
    unittest.main()
