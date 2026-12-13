"""Split the CSIC 2010 text files into requests, and pull out the part an
attacker controls: path, query string and body."""

import re
import urllib.parse
from dataclasses import dataclass

START = re.compile(r"^(GET|POST|PUT) http://", re.MULTILINE)


@dataclass
class Request:
    method: str
    path: str
    query: str
    body: str
    headers: dict[str, str]

    @property
    def payload(self) -> str:
        """Path, query and body, URL-decoded once, as one string."""
        raw = f"{self.path}?{self.query}\n{self.body}"
        return urllib.parse.unquote_plus(raw, encoding="latin-1")


def parse(text: str) -> list[Request]:
    starts = [m.start() for m in START.finditer(text)] + [len(text)]
    out = []
    for a, b in zip(starts, starts[1:]):
        chunk = text[a:b].replace("\r\n", "\n").strip("\n")
        head, _, body = chunk.partition("\n\n")
        lines = head.split("\n")
        method, url, _ = lines[0].split(" ", 2)
        parts = urllib.parse.urlsplit(url)
        headers = {}
        for line in lines[1:]:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        out.append(Request(method, parts.path, parts.query, body.strip(), headers))
    return out
