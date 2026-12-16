"""Read the combined log format that nginx and Apache both write."""
from __future__ import annotations

import gzip
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

_LINE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
                   r'(?: "(?P<referrer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?')


@dataclass(frozen=True, slots=True)
class Hit:
    ip: str
    time: datetime
    method: str
    path: str
    status: int
    size: int
    agent: str


def parse(line: str) -> Hit | None:
    m = _LINE.match(line)
    if not m:
        return None
    try:
        when = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    parts = m["request"].split(" ")
    # Attackers send rubbish that isn't a request at all. Keep it, it's a clue.
    method, path = (parts[0], " ".join(parts[1:-1])) if len(parts) >= 3 and parts[-1].startswith("HTTP/") else ("-", m["request"])
    return Hit(m["ip"], when, method, path, int(m["status"]), 0 if m["size"] == "-" else int(m["size"]), m["agent"] or "")


def read(paths: list[Path]) -> Iterator[Hit | None]:
    """One Hit per line, or None for a line that makes no sense. Reads a line at a time, so size doesn't matter."""
    for path in paths:
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.strip():
                    yield parse(line)
