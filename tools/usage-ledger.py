#!/usr/bin/env -S python3 -I
# SPDX-License-Identifier: MIT
"""Append one row per sandboxed Pi run to a CSV usage ledger.

Usage: usage-ledger.py <out.jsonl> <ledger.csv> <run name>

Columns: month,run,cost,tokens (month is YYYY-MM, cost in USD). cost is blank when the model has no price in
prices.json. The figures come from the {"type":"delegate_usage"} line caps.js writes to Pi's JSON output. Only
top-level lines count: anything the model prints sits inside a JSON string, so it cannot forge one.
"""
import json
import os
import sys
import time


def usage_row(out_path: str):
    row = None
    try:
        with open(out_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith('{"type":"delegate_usage"'):
                    try:
                        row = json.loads(line)
                    except ValueError:
                        pass
    except OSError:
        pass
    return row


def ledger_line(row, name: str, month: str) -> str:
    cost = "" if not row or row.get("cost_usd") is None else repr(float(row["cost_usd"]))
    tokens = str(int(row.get("tokens") or 0)) if row else ""
    return f"{month},{name},{cost},{tokens}\n"


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    out, ledger, name = argv
    os.makedirs(os.path.dirname(os.path.abspath(ledger)), exist_ok=True)
    with open(ledger, "a", encoding="utf-8") as f:
        f.write(ledger_line(usage_row(out), name, time.strftime("%Y-%m")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
