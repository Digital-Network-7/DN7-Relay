#!/usr/bin/env python3
"""Measure a fresh authorized loopback fixture, never a live service."""
from contextlib import ExitStack
import argparse
from pathlib import Path
import platform
import signal
import sys
from time import monotonic
import traceback

sys.dont_write_bytecode = True
from exercise import Exercise
from observe import Failure, emit
from workspace import launch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/release"))
    parser.add_argument("--profile", choices=("smoke", "steps", "hold"), default="smoke")
    parser.add_argument("--mbps", type=int, choices=(30, 200), default=30)
    parser.add_argument("--terminals", type=int, choices=(1, 8, 16, 32))
    parser.add_argument("--minutes", type=int, choices=range(1, 121), metavar="1..120")
    parser.add_argument("--legacy-counters", action="store_true",
                        help="compare a historical build lacking local revocation metrics")
    args = parser.parse_args()
    if args.profile == "hold":
        if args.terminals is None or args.minutes is None:
            parser.error("hold requires --minutes and --terminals")
    elif args.terminals is not None or args.minutes is not None:
        parser.error("--minutes and --terminals apply only to hold")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    start = monotonic()
    emit("start", system=platform.system(), arch=platform.machine(), profile=args.profile,
         terminals=args.terminals, minutes=args.minutes, simulated_mbps=args.mbps)
    try:
        with ExitStack() as stack:
            env = launch(stack, args.bin_dir.resolve(), args.server.resolve(), args.mbps,
                         args.minutes or 0)
            Exercise(env).run(args.profile, args.terminals, args.minutes, args.legacy_counters)
    except Exception as error:
        # Never propagate credentials, asset IDs, paths, addresses or SSH output.
        where = traceback.extract_tb(error.__traceback__)[-1]
        emit("failed", category=str(error) if isinstance(error, Failure) else type(error).__name__,
             source=Path(where.filename).name, line=where.lineno, elapsed_s=round(monotonic()-start, 3))
        return 1
    emit("complete", elapsed_s=round(monotonic()-start, 3))
    return 0


if __name__ == "__main__":
    sys.exit(main())
