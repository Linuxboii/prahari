"""Command line for prahari."""

import argparse
import gzip
import json
import sys

from . import __version__
from .core import analyse
from .term import clean, paint, setup, table


def read(paths):
    for path in paths:
        if path == "-":
            yield from sys.stdin
        else:
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
                yield from fh


def main(argv=None):
    ap = argparse.ArgumentParser(prog="prahari", description="Find attacks in web server access logs.")
    ap.add_argument("logs", nargs="+", help="access logs, .gz allowed, - for stdin")
    ap.add_argument("--min-score", type=int, default=5, help="score at which a client is flagged (default: 5)")
    ap.add_argument("--burst", type=int, default=20, help="401/403/404 count that makes a burst (default: 20)")
    ap.add_argument("--window", type=int, default=60, help="burst window in seconds (default: 60)")
    ap.add_argument("--top", type=int, default=20, help="clients to show (default: 20)")
    ap.add_argument("--ips-only", action="store_true", help="print flagged IPs only, one per line")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--no-color", action="store_true", help="disable colour")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    setup(args.no_color)
    try:
        sources, parsed, skipped = analyse(read(args.logs), args.burst, args.window)
    except OSError as exc:
        print(f"prahari: {exc}", file=sys.stderr)
        return 2
    if not parsed:
        print("prahari: no line matched the common or combined log format", file=sys.stderr)
        return 2
    flagged = sorted((s for s in sources.values() if s.score >= args.min_score),
                     key=lambda s: (-s.score, s.ip))
    if args.ips_only:
        for s in flagged:
            print(clean(s.ip))
    elif args.json:
        print(json.dumps({
            "requests": parsed, "unparsed": skipped, "clients": len(sources),
            "flagged": [{
                "ip": s.ip, "score": s.score, "requests": s.requests, "errors": s.errors,
                "categories": dict(s.categories), "first": s.first.isoformat(), "last": s.last.isoformat(),
                "answered": [dict(zip(("category", "status", "bytes", "target"), a)) for a in s.answered],
                "samples": s.samples} for s in flagged]}, indent=2))
    else:
        show(flagged[: args.top], parsed, skipped, len(sources), len(flagged))
    return 1 if flagged else 0


def show(flagged, parsed, skipped, clients, total):
    print(f"{parsed} requests, {clients} clients, {total} flagged, {skipped} unparsed\n")
    if not flagged:
        print(paint("nothing suspicious", "green"))
        return
    print(table(["CLIENT", "SCORE", "REQS", "4XX", "FIRST SEEN", "CATEGORIES"], [
        [paint(clean(s.ip), "red"), s.score, s.requests, s.errors, s.first.strftime("%Y-%m-%d %H:%M:%S"),
         ", ".join(f"{k}:{v}" for k, v in s.categories.most_common())] for s in flagged]))
    for s in flagged:
        print("\n" + paint(clean(s.ip), "bold"))
        for name, target in s.samples.items():
            print(f"  {name:<15} {clean(target, 90)}")
        for cat, status, size, target in s.answered[:5]:
            print(paint(f"  ANSWERED {status}    {cat}, {size} bytes: {clean(target, 60)}", "red", "bold"))
