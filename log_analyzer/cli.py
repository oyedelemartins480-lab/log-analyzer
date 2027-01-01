"""Command line entry point."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from .parse import read
from .rules import Watcher


def clean(text: str, limit: int = 70) -> str:
    """Attackers choose what goes in your log. Printed raw, it could recolour, clear or
    retitle your terminal, so anything that isn't plain text is shown as a code."""
    safe = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)
    return safe if len(safe) <= limit else safe[: limit - 1] + "…"


def size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return ""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="log-analyzer", description="Summarise access logs and flag suspicious visitors.")
    ap.add_argument("logs", nargs="+", type=Path, help="log files, .gz is fine")
    ap.add_argument("-n", "--top", type=int, default=5)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-on", choices=("high", "medium"), help="exit with 1 if something this serious is found")
    a = ap.parse_args(argv)

    watcher, pages, missing, statuses, hours = Watcher(), Counter(), Counter(), Counter(), Counter()
    ips, sent, total, unreadable, first, last = set(), 0, 0, 0, None, None
    try:
        for hit in read(a.logs):
            if hit is None:
                unreadable += 1
                continue
            total += 1
            page = hit.path.split("?")[0]
            statuses[f"{hit.status // 100}xx"] += 1
            if hit.status == 404:
                missing[page] += 1
            elif hit.status < 400:
                pages[page] += 1
            hours[hit.time.hour] += 1
            ips.add(hit.ip)
            sent += hit.size
            first, last = min(first or hit.time, hit.time), max(last or hit.time, hit.time)
            watcher.see(hit)
    except (OSError, EOFError) as err:  # EOFError: a half-written .gz
        print(f"log-analyzer: {err}", file=sys.stderr)
        return 2
    if not total:
        print("log-analyzer: no lines in the combined log format", file=sys.stderr)
        return 2

    found = watcher.report()
    if a.json:
        print(json.dumps({"requests": total, "visitors": len(ips), "bytes": sent, "statuses": statuses, "pages": pages.most_common(a.top), "missing": missing.most_common(a.top),
                          "findings": [{**f.__dict__, "first": f.first.isoformat(), "last": f.last.isoformat()} for f in found]}, indent=2))
    else:
        print(f"{total:,} requests from {len(ips):,} addresses, {size(sent)} sent")
        print(f"{first:%d %b %H:%M} to {last:%d %b %H:%M}" + (f", {unreadable} unreadable line(s)" if unreadable else ""))
        print("\n" + "   ".join(f"{k} {v / total:.0%}" for k, v in sorted(statuses.items())))
        top = max(hours.values())
        print("\nBy hour  " + "".join(" ▁▂▃▄▅▆▇█"[round(hours[h] / top * 8)] for h in range(24)) + "  (midnight to 11pm)")
        for title, counts in (("Popular", pages), ("Not found", missing)):
            if counts:
                print(f"\n{title}")
                for page, n in counts.most_common(a.top):
                    print(f"  {n:>6,}  {clean(page)}")
        print("\nWorth a look" if found else "\nNothing suspicious.")
        for f in found:
            print(f"  {f.level.upper():<7}{f.ip} {f.what}, {f.count} time{'s' * (f.count != 1)}\n         {clean(f.example)}")
    bad = {"high": {"high"}, "medium": {"high", "medium"}}.get(a.fail_on, set())
    return 1 if any(f.level in bad for f in found) else 0


if __name__ == "__main__":
    sys.exit(main())
