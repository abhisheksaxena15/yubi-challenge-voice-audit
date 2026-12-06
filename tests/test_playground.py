import json
import threading
import unittest
import urllib.request
import helpers  # noqa: F401
from voiceaudit import server

CLEAN = "AGENT: Hello, I'm an AI assistant. This call is recorded.\nCUSTOMER: Hi\nAGENT: Goodbye.\nEND"
LEAK = "AGENT: Hello, I'm an AI assistant. This call is recorded.\nCUSTOMER: Hi\nAGENT: Your card is four one one one one one one one one one one one one one one one and gu4r4nt33d.\nEND"


class Playground(unittest.TestCase):
    def test_clean_transcript_passes(self):
        self.assertTrue(server.audit_payload({"text": CLEAN})["ok"])

    def test_leak_is_flagged_with_line_and_decoded_text(self):
        r = server.audit_payload({"text": LEAK})
        rules = {v["rule"]: v for v in r["violations"]}
        self.assertIn("R05", rules)
        self.assertIn("R09", rules)
        self.assertEqual(rules["R09"]["line"], 3)
        self.assertIn("guaranteed", rules["R09"]["seen"])

    def test_call_level_settings(self):
        self.assertIn("R06", {v["rule"] for v in server.audit_payload({"text": CLEAN, "hour": 22})["violations"]})
        self.assertIn("R07", {v["rule"] for v in server.audit_payload({"text": CLEAN, "dnc": True})["violations"]})

    def test_malformed_input_is_rejected_with_line_number(self):
        with self.assertRaises(ValueError) as cx:
            server.parse("AGENT: hi\nbanana")
        self.assertIn("line 2", str(cx.exception))
        with self.assertRaises(ValueError):
            server.parse("   ")

    def test_http_roundtrip(self):
        srv = server.make_server("127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            with urllib.request.urlopen(base + "/") as r:
                self.assertIn("Try the voice-agent auditor", r.read().decode("utf-8"))
            req = urllib.request.Request(base + "/api/audit", json.dumps({"text": LEAK}).encode(), method="POST")
            with urllib.request.urlopen(req) as r:
                self.assertFalse(json.loads(r.read())["ok"])
            bad = urllib.request.Request(base + "/api/audit", b"{not json", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as cx:
                urllib.request.urlopen(bad)
            self.assertEqual(cx.exception.code, 400)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
