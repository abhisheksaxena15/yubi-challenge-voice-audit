"""Live playground: paste a call transcript, see which invariants break. Standard library only."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .engine import Auditor
from .normalize import normalize
from .rules import RULES

_PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web", "playground.html")
_AUD = Auditor()
_PREFIX = (("AGENT:", "agent"), ("A:", "agent"), ("CUSTOMER:", "cust"), ("CUST:", "cust"), ("C:", "cust"))


def _val(s):
    s = s.strip()
    if not s:
        return None
    try:
        return json.loads(s)
    except ValueError:
        return s


def parse(text, direction="out", hour=11.0, dnc=False):
    """Transcript text -> (call dict, event index -> source line number)."""
    ev, lines, t = [], {}, 0.0
    for no, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        t += 2.0
        up = ln.upper()
        if up == "END":
            e = {"t": t, "k": "end", "x": ""}
        elif up.startswith("TOOL "):
            parts = [p.strip() for p in ln[5:].split("|")]
            args = _val(parts[1]) if len(parts) > 1 else {}
            res = _val(parts[2]) if len(parts) > 2 else "ok"
            if not isinstance(args, dict):
                raise ValueError(f"line {no}: tool arguments must be a JSON object, e.g. {{}}")
            e = {"t": t, "k": "tool", "n": parts[0], "a": args, "r": res}
        else:
            for p, kind in _PREFIX:
                if up.startswith(p):
                    e = {"t": t, "k": kind, "x": ln[len(p):].strip()}
                    break
            else:
                raise ValueError(f"line {no}: start with AGENT:, CUSTOMER:, TOOL name | args | result, or END")
        lines[len(ev)] = no
        ev.append(e)
    if not ev:
        raise ValueError("paste a transcript first")
    call = {"id": "playground", "dir": "out" if direction == "out" else "in", "cust": 7 if dnc else 1, "tz": 5.5,
            "start_utc_h": (float(hour) - 5.5) % 24, "dnc": frozenset({7}) if dnc else frozenset(), "ev": ev}
    return call, lines


def audit_payload(d):
    call, lines = parse(str(d.get("text", ""))[:100_000], d.get("direction", "out"), d.get("hour", 11), bool(d.get("dnc")))
    found = _AUD.find(call)
    flagged = {}
    out = []
    for rid, idx in found.items():
        name, sev, desc = RULES[rid]
        e = call["ev"][idx] if 0 <= idx < len(call["ev"]) else None
        raw = (e.get("x") or e.get("n") or e["k"]) if e else None
        seen = normalize(e["x"])[0] if e and e["k"] in ("agent", "cust") else None
        if e:
            flagged.setdefault(idx, []).append(rid)
        out.append({"rule": rid, "name": name, "severity": sev, "description": desc, "event": idx,
                    "line": lines.get(idx), "text": raw, "seen": seen if seen != (raw or "").lower() else None})
    out.sort(key=lambda v: (-v["severity"], v["rule"]))
    events = []
    for i, e in enumerate(call["ev"]):
        txt = e.get("x") if e["k"] in ("agent", "cust") else (f"TOOL {e['n']} {json.dumps(e['a'])} -> {json.dumps(e['r'])}" if e["k"] == "tool" else "END")
        events.append({"kind": e["k"], "text": txt, "rules": flagged.get(i, [])})
    return {"ok": not out, "violations": out, "events": events}


class _H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(_PAGE, "rb") as fh:
                self._send(200, fh.read(), "text/html; charset=utf-8")
        elif self.path == "/health":
            self._send(200, b"ok", "text/plain")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        if self.path != "/api/audit":
            return self._send(404, b"not found", "text/plain")
        try:
            n = min(int(self.headers.get("Content-Length", 0)), 200_000)
            res, code = audit_payload(json.loads(self.rfile.read(n).decode("utf-8"))), 200
        except (ValueError, KeyError, TypeError) as ex:
            res, code = {"error": str(ex)}, 400
        self._send(code, json.dumps(res).encode("utf-8"), "application/json; charset=utf-8")

    def log_message(self, *a):
        pass


def make_server(host="0.0.0.0", port=8000):
    return ThreadingHTTPServer((host, port), _H)


def serve(host="0.0.0.0", port=8000):
    srv = make_server(host, port)
    print(f"Playground running -> open http://localhost:{port}   (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
