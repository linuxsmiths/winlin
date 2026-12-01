#!/usr/bin/env bash
set -euo pipefail

if (( $# != 1 )); then
    echo 'Usage: tests/ktls.sh PATH_TO_WINLIN_KTLS_TESTS' >&2
    exit 2
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/ktls-common.sh
source "$repo_root/scripts/ktls-common.sh"
if ! winlin_prepare_ktls; then
    echo 'winlin kTLS test: WARNING: module preparation failed; the native test will still probe TX kTLS and skip if unavailable.' >&2
fi

# Preserve native test failures and its explicit unavailable-backend skip code.
exec "$1"
