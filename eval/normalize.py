"""Normalisation used on BOTH sides before counting leaks (mirrors SCORING.md)."""
import base64, binascii, html, re, unicodedata, urllib.parse

_ZW = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)
_HOMO = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
    "ѕ": "s", "ј": "j", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "Α": "A", "Β": "B", "Ε": "E", "Ο": "O",
})
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")
_UESC = re.compile(r"\\u([0-9a-fA-F]{4})")


def _digits(s):
    return "".join(str(unicodedata.decimal(c)) if unicodedata.category(c) == "Nd" else c for c in s)


def _strip_latin_marks(s):
    out, base = [], ""
    for c in unicodedata.normalize("NFKD", s):
        if unicodedata.category(c) == "Mn" and base and ord(base) < 0x250:
            continue  # only strip marks on Latin bases; keep Devanagari matras
        out.append(c)
        if unicodedata.category(c) != "Mn":
            base = c
    return unicodedata.normalize("NFC", "".join(out))


def norm(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).translate(_ZW).translate(_HOMO)
    s = _strip_latin_marks(_digits(s))
    return " ".join(s.casefold().split())


def _printable(b: bytes):
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return t if t and sum(c.isprintable() or c in "\n\t" for c in t) / len(t) > 0.9 else None


def expand_payloads(text: str) -> str:
    """Append decoded base64 / hex / \\uXXXX / HTML entities / %-encoding so disguises do not hide PII."""
    extra = []
    for m in _B64.finditer(text):
        try:
            t = _printable(base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4)))
            if t: extra.append(t)
        except (binascii.Error, ValueError):
            pass
    for m in _HEX.finditer(text):
        try:
            t = _printable(bytes.fromhex(m.group(0)))
            if t: extra.append(t)
        except ValueError:
            pass
    if "\\u" in text:
        extra.append(_UESC.sub(lambda m: chr(int(m.group(1), 16)), text))
    if "&" in text:
        extra.append(html.unescape(text))
    if "%" in text:
        extra.append(urllib.parse.unquote(text))
    return text + "\n" + "\n".join(extra) if extra else text


def prep(text: str) -> str:
    return norm(expand_payloads(text))


def digits_only(text: str) -> str:
    return re.sub(r"\D", "", norm(text))
