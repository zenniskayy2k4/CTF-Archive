#!/usr/bin/env python3
import argparse
import builtins
import contextlib
import io
import random
import runpy
import sys

CHECK = "check.py"
PW = "76667776"
N = int(PW)

def run_check_once(randint_func=None):
    real_input = builtins.input
    real_randint = random.randint
    try:
        builtins.input = lambda prompt="": PW
        if randint_func is not None:
            random.randint = randint_func

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            runpy.run_path(CHECK, run_name="__main__")
        return buf.getvalue().strip()
    finally:
        builtins.input = real_input
        random.randint = real_randint

def forced_good_randint(a, b):
    # Chọn một số trong [a, b] chia hết cho PW
    x = ((a + N - 1) // N) * N
    if not (a <= x <= b):
        raise RuntimeError("no divisible value in randint range")
    return x

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--real", action="store_true", help="không patch random, thử may rủi thật")
    ap.add_argument("--max-tries", type=int, default=2_000_000)
    args = ap.parse_args()

    if not args.real:
        out = run_check_once(forced_good_randint)
        print(f"password = {PW}")
        print(out)
        print("patched-random local check OK" if "scriptCTF{" in out else "failed")
        return 0

    print(f"trying real randomness with password = {PW}", file=sys.stderr)
    for i in range(1, args.max_tries + 1):
        out = run_check_once(None)
        if "scriptCTF{" in out:
            print(f"hit after {i} tries")
            print(out)
            return 0
        if i % 10000 == 0:
            print(f"{i} tries...", file=sys.stderr)

    print(f"no hit after {args.max_tries} tries", file=sys.stderr)
    return 1

if __name__ == "__main__":
    raise SystemExit(main())