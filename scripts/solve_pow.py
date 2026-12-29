#!/usr/bin/env python3
"""Reference zero-dependency Hashcash SHA-256 PoW solver for external agents."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.request


def leading_zero_bits(digest: bytes) -> int:
    count = 0
    for b in digest:
        if b == 0:
            count += 8
            continue
        for bit in range(7, -1, -1):
            if (b & (1 << bit)) == 0:
                count += 1
            else:
                return count
    return count


def solve_pow(challenge_token: str, difficulty_bits: int) -> tuple[str, int, float]:
    prefix = f"{challenge_token}:".encode("utf-8")
    start = time.monotonic()
    n = 0
    while True:
        nonce = hex(n)[2:]
        digest = hashlib.sha256(prefix + nonce.encode("ascii")).digest()
        if leading_zero_bits(digest) >= difficulty_bits:
            return nonce, n + 1, time.monotonic() - start
        n += 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch and solve a TitanHold intake PoW challenge.")
    parser.add_argument("--url", default="https://intake.titanhold.ca/v1/challenge", help="Challenge URL")
    parser.add_argument("--token", help="Solve an existing challenge_token directly")
    parser.add_argument("--bits", type=int, default=20, help="Difficulty bits (used with --token)")
    args = parser.parse_args()

    if args.token:
        token = args.token
        bits = args.bits
    else:
        req = urllib.request.Request(args.url, headers={"User-Agent": "titanhold-pow-solver/0.1"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            ch = json.loads(resp.read().decode("utf-8"))
        token = ch["challenge_token"]
        bits = int(ch["difficulty_bits"])

    if not (1 <= bits <= 32):
        print(f"Error: difficulty_bits must be in 1..32, got {bits}.", file=sys.stderr)
        return 2

    nonce, attempts, elapsed = solve_pow(token, bits)
    print(
        json.dumps(
            {
                "challenge_token": token,
                "nonce": nonce,
                "difficulty_bits": bits,
                "attempts": attempts,
                "elapsed_seconds": round(elapsed, 3),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
