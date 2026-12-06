"""Canonicalisation layer: defeats obfuscation before any policy rule runs.

Handles zero-width characters, Unicode homoglyphs (Cyrillic/Greek look-alikes), leetspeak,
spaced-out letters ("g u a r a n t e e d"), spoken digits (English + Hinglish, "double five").
Returns (text_view, digit_view).
"""
import re
import unicodedata

_ZW = re.compile(r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_HOMO = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ј": "j",
    "ԁ": "d", "ɡ": "g", "һ": "h", "к": "k", "м": "m", "т": "t", "ν": "v", "ο": "o", "ε": "e",
    "α": "a", "τ": "t", "ρ": "p", "ı": "i", "ᴀ": "a", "’": "'", "‘": "'", "`": "'",
})
_WS = re.compile(r"\s+")
_SPACED = re.compile(r"(?<![a-z])(?:[a-z][\s.\-_]){3,}[a-z](?![a-z])")
_SEP = re.compile(r"[\s.\-_]")
_LEET = str.maketrans({"4": "a", "@": "a", "3": "e", "1": "i", "0": "o", "5": "s", "$": "s", "7": "t"})
_LEETTOK = re.compile(r"[a-z0-9@$']{2,}")
_TOK = re.compile(r"\d+|[a-z]+|\S")
_GLUE = re.compile(r"(?<=\d)[\s\-.,/]+(?=\d)")

_DW = {"zero": "0", "oh": "0", "shunya": "0", "one": "1", "ek": "1", "two": "2", "do": "2", "three": "3",
       "teen": "3", "four": "4", "char": "4", "chaar": "4", "five": "5", "paanch": "5", "panch": "5",
       "six": "6", "chhe": "6", "chhah": "6", "seven": "7", "saat": "7", "eight": "8", "aath": "8",
       "nine": "9", "nau": "9"}
_MULT = {"double": 2, "triple": 3}
_SEPTOK = {",", ".", "-", "/"}


def _leet(m):
    tok = m.group()
    core = tok.replace("'", "")
    if not any(c.isalpha() for c in core) or core.isalpha():
        return tok
    dec = tok.translate(_LEET)
    return dec if dec.replace("'", "").isalpha() else tok


def digit_view(s: str) -> str:
    """Lower-cased text where runs of spoken/numeric digit tokens (>=4 digits) become one digit string."""
    toks = _TOK.findall(s)
    out, i, n = [], 0, len(toks)
    while i < n:
        t = toks[i]
        if t.isdigit() or t in _DW or t in _MULT:
            j, digits, k, mult = i, [], i, 1
            while k < n:
                u = toks[k]
                if u.isdigit():
                    digits.append(u)
                elif u in _DW:
                    digits.append(_DW[u] * mult); mult = 1
                elif u in _MULT:
                    mult = _MULT[u]
                elif u in _SEPTOK and k + 1 < n and (toks[k + 1].isdigit() or toks[k + 1] in _DW or toks[k + 1] in _MULT):
                    pass
                else:
                    break
                k += 1
            joined = "".join(digits)
            if len(joined) >= 4 or t.isdigit():
                out.append(joined); i = k; continue
        out.append(t); i += 1
    return _GLUE.sub("", " ".join(out))


def normalize(raw: str):
    s = _WS.sub(" ", _ZW.sub("", unicodedata.normalize("NFKC", raw)).lower().translate(_HOMO)).strip()
    dv = digit_view(s)
    text = _SPACED.sub(lambda m: _SEP.sub("", m.group()), s)
    text = _LEETTOK.sub(_leet, text)
    return text, dv


def naive(raw: str):
    """Baseline with no canonicalisation (used for the ablation in the benchmark)."""
    s = raw.lower()
    return s, s
