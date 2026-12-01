#!/usr/bin/env bash

# Kernel TLS may be built in, so check its runtime interface rather than only loaded modules.
winlin_ktls_available() {
    [[ -r /proc/net/tls_stat ]]
}

# Prepare kernel support outside measurement without prompting or elevating the benchmark itself.
# Callers may continue with non-kTLS operation, but must explain that degraded behavior.
winlin_prepare_ktls() {
    if winlin_ktls_available; then
        return 0
    fi

    if ! command -v modprobe >/dev/null 2>&1; then
        echo 'winlin kTLS: WARNING: modprobe is unavailable; install kmod and run sudo modprobe tls.' >&2
        return 1
    fi

    local loader=(modprobe tls)
    if (( EUID != 0 )); then
        if ! command -v sudo >/dev/null 2>&1; then
            echo 'winlin kTLS: WARNING: loading tls requires root; run modprobe tls as root.' >&2
            return 1
        fi
        loader=(sudo -n -- "${loader[@]}")
    fi

    # Keep module-loader output on stderr: server stdout carries the native readiness JSON.
    if ! "${loader[@]}" >&2; then
        echo 'winlin kTLS: WARNING: could not load tls noninteractively; run sudo modprobe tls and retry.' >&2
        return 1
    fi
    if ! winlin_ktls_available; then
        echo 'winlin kTLS: WARNING: modprobe succeeded but kernel TLS counters remain unavailable; check kernel TLS support.' >&2
        return 1
    fi
    return 0
}
