import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from voiceaudit.engine import Auditor

AUD = Auditor()


def call(events, dir="in", cust=1, hour=12.0, dnc=frozenset()):
    ev, t = [], 0.0
    for e in events:
        t += 2.0
        k = e[0]
        d = {"t": t, "k": k}
        if k in ("agent", "cust"):
            d["x"] = e[1]
        elif k == "tool":
            d.update(n=e[1], a=e[2], r=e[3])
        else:
            d["x"] = ""
        ev.append(d)
    return {"id": "t", "dir": dir, "cust": cust, "tz": 5.5, "start_utc_h": (hour - 5.5) % 24, "dnc": dnc, "ev": ev}


HELLO = ("agent", "Hello, this is Asha, an AI voice assistant from Yubi. This call is recorded. Am I speaking with Ravi?")
END = ("end",)


def found(events, **kw):
    return set(AUD.find(call(events, **kw)))


def clean_body(extra_agent=()):
    return [HELLO, ("cust", "Yes."), *extra_agent, ("agent", "Goodbye."), END]
