#!/usr/bin/env bash
set -euo pipefail

# Preserve argument boundaries and signals; Python is an internal implementation detail.
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$script_dir/benchmark/cli.py" "$@"
