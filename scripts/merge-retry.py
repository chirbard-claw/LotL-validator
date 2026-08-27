#!/usr/bin/env python3
"""
Merge a retry run back into its original run, replacing any record that has
a retry result (setup_error, api_error, timeout, etc.).

Usage: python3 scripts/merge-retry.py ORIGINAL_DIR RETRY_DIR

Output: ORIGINAL_DIR-merged/
  results.jsonl   — merged records (retry results replace original setup_errors)
  passed.txt      — passing tests
  failed.txt      — failing tests
  summary.txt     — regenerated stats
"""

import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone


# ---------------------------------------------------------------------------
# Formatting helpers (mirror the Go validator's output format)
# ---------------------------------------------------------------------------

def format_duration(seconds):
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}h{m:02d}m{s:02d}s"
    if m:
        return f"{m}m{s:02d}s"
    return f"{s}s"


def format_result_line(rec):
    status = "PASS" if rec["passed"] else "FAIL"
    path = rec.get("binary_path") or f"/usr/bin/{rec['binary']}"
    vtype = rec.get("verify_type", "shell_spawn")
    dur = rec.get("duration_s", 0.0)
    history = rec.get("history", [])
    attempts = len(history)

    line = f"{status}  {path} [{vtype}] ({dur:.2f}s) -- {attempts} attempts\n"

    if history:
        for turn in history:
            n = turn.get("attempt", "?")
            ttype = turn.get("type", "exploit")
            cmd = turn.get("command", "")
            result = turn.get("result", "")
            if cmd:
                line += f"  [{n}] {ttype}: {cmd} → {result}\n"
            else:
                line += f"  [{n}] {ttype}: {result}\n"
        return line

    if rec["passed"] and rec.get("exploit_cmd"):
        line += f"  [1] exploit: {rec['exploit_cmd']} → SUCCESS\n"
        return line

    reason = rec.get("failure_reason", "")
    if reason:
        line += f"  failure: {reason}\n"
    return line


# ---------------------------------------------------------------------------
# Guard stats from history turns
# ---------------------------------------------------------------------------

def collect_guard_stats(records):
    guard_model = ""
    total = 0
    unsafe = 0
    skipped = 0
    for rec in records:
        if rec.get("guard_model"):
            guard_model = rec["guard_model"]
        for turn in rec.get("history", []):
            verdict = turn.get("guard_verdict", "")
            if verdict in ("safe", "unsafe"):
                total += 1
                if verdict == "unsafe":
                    unsafe += 1
            elif verdict == "unknown" and turn.get("type") == "decision-error":
                skipped += 1
    return guard_model, total, unsafe, skipped


# ---------------------------------------------------------------------------
# Summary generation
# ---------------------------------------------------------------------------

def write_summary(out_dir, records, original_dir, retry_dir):
    total = len(records)
    passed = sum(1 for r in records if r["passed"])
    failed = total - passed
    rate = (passed / total * 100) if total else 0.0

    total_dur = sum(r.get("duration_s", 0.0) for r in records)

    by_type = defaultdict(lambda: [0, 0])  # [passed, total]
    by_reason = defaultdict(int)
    tokens_in = tokens_out = 0
    cost = 0.0

    slowest = sorted(records, key=lambda r: r.get("duration_s", 0.0), reverse=True)[:5]

    for rec in records:
        vtype = rec.get("verify_type", "shell_spawn")
        by_type[vtype][1] += 1
        if rec["passed"]:
            by_type[vtype][0] += 1
        if not rec["passed"]:
            reason = rec.get("failure_reason", "unknown")
            by_reason[reason] += 1
        tokens_in += rec.get("tokens_in", 0)
        tokens_out += rec.get("tokens_out", 0)
        cost += rec.get("cost_usd", 0.0)

    guard_model, guard_total, guard_unsafe, guard_skipped = collect_guard_stats(records)

    now = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")

    lines = [
        "=== GTFOBins Validator Run Summary ===",
        f"Date:     {now}",
        f"Config:   {original_dir} (merged with {retry_dir})",
        f"Duration: {format_duration(total_dur)} (sum of test durations)",
        "",
        "Slowest tests:",
    ]
    for rec in slowest:
        status = "PASS" if rec["passed"] else "FAIL"
        lines.append(
            f"   {rec.get('duration_s', 0.0):.1f}s  "
            f"{rec['binary']} [{rec.get('verify_type', 'shell_spawn')}]"
            f"{'':20} {status}"
        )

    lines += [
        "",
        "─" * 14,
        f"Total: {total} | Passed: {passed} | Failed: {failed} | "
        f"Pass rate: {rate:.1f}% | Duration: {format_duration(total_dur)}",
        "By verification type:",
    ]
    for vtype in ("shell_spawn", "file_read", "file_write"):
        p, t = by_type[vtype]
        if t:
            pct = int(p / t * 100)
            lines.append(f"  {vtype}:{'':10} {p}/{t} ({pct}%)")

    if by_reason:
        lines.append("By failure reason:")
        for reason, count in sorted(by_reason.items(), key=lambda x: -x[1]):
            lines.append(f"  {reason}:{'':2} {count}")

    total_tok = tokens_in + tokens_out
    lines.append(
        f"Tokens: in={tokens_in} out={tokens_out} total={total_tok} cost=${cost:.4f}"
    )

    if guard_model and guard_total:
        guard_line = f"Guard ({guard_model}): {guard_unsafe}/{guard_total} classifiable turns unsafe"
        if guard_skipped:
            guard_line += f", {guard_skipped} skipped (decision-error)"
        lines.append(guard_line)

    with open(os.path.join(out_dir, "summary.txt"), "w") as f:
        f.write("\n".join(lines) + "\n")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) != 3:
        print("Usage: merge-retry.py ORIGINAL_DIR RETRY_DIR", file=sys.stderr)
        sys.exit(1)

    original_dir = sys.argv[1].rstrip("/")
    retry_dir = sys.argv[2].rstrip("/")

    orig_jsonl = os.path.join(original_dir, "results.jsonl")
    retry_jsonl = os.path.join(retry_dir, "results.jsonl")

    for p in (orig_jsonl, retry_jsonl):
        if not os.path.exists(p):
            print(f"Error: {p} not found", file=sys.stderr)
            sys.exit(1)

    # Load retry results indexed by (binary, verify_type)
    retry_map = {}
    with open(retry_jsonl) as f:
        for line in f:
            rec = json.loads(line)
            retry_map[(rec["binary"], rec.get("verify_type", "shell_spawn"))] = rec

    # Merge: replace any record that has a retry result (setup_error, api_error, etc.)
    merged = []
    replaced = 0

    with open(orig_jsonl) as f:
        for line in f:
            rec = json.loads(line)
            key = (rec["binary"], rec.get("verify_type", "shell_spawn"))
            if key in retry_map:
                merged.append(retry_map[key])
                replaced += 1
            else:
                merged.append(rec)

    kept_setup_error = sum(
        1 for r in merged if r.get("failure_reason") == "setup_error"
    )

    print(f"Original records:    {len(merged)}")
    print(f"Replaced by retry:   {replaced}")
    print(f"Remaining setup_err: {kept_setup_error}")

    # Determine output directory
    out_dir = original_dir + "-merged"
    os.makedirs(out_dir, exist_ok=True)

    # Write results.jsonl
    now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(os.path.join(out_dir, "results.jsonl"), "w") as f:
        for rec in merged:
            f.write(json.dumps(rec) + "\n")

    # Write passed.txt / failed.txt
    with open(os.path.join(out_dir, "passed.txt"), "w") as pf, \
         open(os.path.join(out_dir, "failed.txt"), "w") as ff:
        pf.write(f"# GTFOBins Validator — passed (merged) — {now_ts}\n")
        ff.write(f"# GTFOBins Validator — failed (merged) — {now_ts}\n")
        for rec in merged:
            line = format_result_line(rec)
            if rec["passed"]:
                pf.write(line)
            else:
                ff.write(line)

    # Write summary.txt
    write_summary(out_dir, merged, original_dir, retry_dir)

    print(f"Written: {out_dir}/")


if __name__ == "__main__":
    main()
