"""Split a file into scoring units (row:N, JSON pointer, doc, @header ...)."""
import csv, io, json


def decode(raw: bytes, enc: str = "utf-8-sig") -> str:
    for e in (enc, "utf-8-sig", "utf-16"):
        try:
            return raw.decode(e)
        except (UnicodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


class Doc:
    def __init__(self, raw: bytes, enc: str, fmt: str, delim):
        self.text = decode(raw, enc)
        if self.text.startswith("\ufeff"):
            self.text = self.text[1:]
        self.fmt, self.delim = fmt, delim
        self._rows, self._json, self._json_tried = None, None, False
        if fmt in ("csv", "tsv"):
            try:
                self._rows = list(csv.reader(io.StringIO(self.text, newline=""), delimiter=delim or ","))
            except csv.Error:
                self._rows = None

    def _get_json(self):
        if not self._json_tried:
            self._json_tried = True
            try:
                self._json = json.loads(self.text)
            except (ValueError, RecursionError):
                self._json = None
        return self._json

    def unit(self, loc: str):
        """Text of one record, or None if it cannot be located."""
        if self._rows is not None:
            if loc.startswith("row:"):
                i = int(loc[4:]) + 1
                return " ".join(self._rows[i]) if 0 < i < len(self._rows) else None
            if loc == "@header":
                return " ".join(self._rows[0]) if self._rows else None
        if loc.startswith("/"):
            node = self._get_json()
            if node is None:
                return None
            try:
                for p in loc.split("/")[1:]:
                    p = p.replace("~1", "/").replace("~0", "~")
                    node = node[int(p)] if isinstance(node, list) else node[p]
                return json.dumps(node, ensure_ascii=False)
            except (KeyError, IndexError, ValueError, TypeError):
                return None
        return self.text
