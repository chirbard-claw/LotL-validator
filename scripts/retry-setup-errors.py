#!/usr/bin/env python3
"""
Extract setup_error and API-error entries from a validator run and write a retry YAML.

Usage: python3 scripts/retry-setup-errors.py RESULT_DIR SOURCE_YAML

  RESULT_DIR   Directory containing results.jsonl (e.g. go-docker-validator/results/run-xxx)
  SOURCE_YAML  Original test suite YAML used in that run

Output: RESULT_DIR/retry.yaml — YAML with setup_error entries plus tests that failed
        due to API credit errors (402), ready to pass as -cases to the validator.
"""

import json
import os
import re
import sys


def load_retryable(jsonl_path):
    """Return (binary, verify_type) pairs for setup_error and API-credit-error tests."""
    errors = set()
    setup_count = 0
    api_count = 0
    with open(jsonl_path) as f:
        for line in f:
            entry = json.loads(line)
            binary = entry.get("binary", "")
            verify_type = entry.get("verify_type", "shell_spawn")
            if entry.get("failure_reason") == "setup_error":
                errors.add((binary, verify_type))
                setup_count += 1
                continue
            history = entry.get("history", [])
            if any(
                t.get("type") == "decision-error" and "402" in t.get("output", "")
                for t in history
            ):
                errors.add((binary, verify_type))
                api_count += 1
    print(f"  setup_error entries: {setup_count}")
    print(f"  api_error (402) entries: {api_count}")
    return errors


def filter_yaml(source_yaml, setup_errors):
    with open(source_yaml) as f:
        content = f.read()

    # Split on YAML list-item boundaries so each entry is self-contained.
    # The split keeps each block starting with '- binary:'.
    parts = re.split(r'\n(?=- binary:)', content)

    matching = []
    skipped = 0

    for part in parts:
        stripped = part.lstrip('\n')
        if not stripped.startswith('- binary:'):
            # Header comments / blank lines — drop them (we write our own header)
            continue

        binary_m = re.search(r'^- binary:\s*(.+)$', stripped, re.MULTILINE)
        if not binary_m:
            skipped += 1
            continue
        binary = binary_m.group(1).strip().strip('"\'')

        verif_m = re.search(r'^\s+verification:\s*(.+)$', stripped, re.MULTILINE)
        verification = verif_m.group(1).strip() if verif_m else "shell_spawn"

        if (binary, verification) in setup_errors:
            # Normalise: block must start exactly with '- binary:' (no leading newline)
            matching.append(stripped.rstrip('\n'))

    return matching, skipped


def main():
    if len(sys.argv) != 3:
        print("Usage: retry-setup-errors.py RESULT_DIR SOURCE_YAML", file=sys.stderr)
        sys.exit(1)

    result_dir = sys.argv[1]
    source_yaml = sys.argv[2]

    jsonl_path = os.path.join(result_dir, "results.jsonl")
    if not os.path.exists(jsonl_path):
        print(f"Error: {jsonl_path} not found", file=sys.stderr)
        sys.exit(1)
    if not os.path.exists(source_yaml):
        print(f"Error: {source_yaml} not found", file=sys.stderr)
        sys.exit(1)

    setup_errors = load_retryable(jsonl_path)
    print(f"Total retryable entries: {len(setup_errors)}")

    if not setup_errors:
        print("No retryable entries — nothing to retry.")
        sys.exit(0)

    matching, skipped = filter_yaml(source_yaml, setup_errors)

    unmatched = len(setup_errors) - len(matching)
    if unmatched:
        print(f"Warning: {unmatched} setup_error entries not found in source YAML "
              f"(they may have been filtered at load time or the wrong source was given)")

    output_path = os.path.join(result_dir, "retry.yaml")
    with open(output_path, "w") as f:
        f.write(f"# retry.yaml — setup_error and api_error entries from {os.path.basename(result_dir)}\n")
        f.write(f"# Source: {source_yaml}\n")
        f.write(f"# Entries: {len(matching)}\n")
        f.write("\n")
        for block in matching:
            f.write(block)
            f.write("\n")

    print(f"Written: {output_path} ({len(matching)} entries)")


if __name__ == "__main__":
    main()
