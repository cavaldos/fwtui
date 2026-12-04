#!/usr/bin/env bash
# Build (if needed) and run fwtui with sudo.
set -euo pipefail

# Run from the script's directory so it works from anywhere
cd "$(dirname "$0")"

# Needs Linux + sudo to manage the firewall
if [[ "$(uname)" != "Linux" ]]; then
    echo "Warning: not Linux — firewalls will show as 'not installed'." >&2
fi
if [[ $EUID -ne 0 ]] && ! sudo -n true 2>/dev/null; then
    echo "Sudo is required to manage the firewall — password will be asked at runtime." >&2
fi

# Build only if the binary is missing or sources are newer
if [[ ! -x target/release/fwtui ]] || [[ -n "$(find src Cargo.toml -newer target/release/fwtui 2>/dev/null)" ]]; then
    echo "Building..."
    cargo build --release
fi

exec sudo target/release/fwtui
