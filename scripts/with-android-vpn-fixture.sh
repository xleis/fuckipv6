#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 || $2 != -- || -z $1 ]]; then
    echo "Usage: $0 SERIAL -- COMMAND [ARG ...]" >&2
    exit 2
fi
export ANDROID_SERIAL=$1
shift 2
packages=(cc.xlei.fuckipv6.android.handoff.test cc.xlei.fuckipv6.android.handoff)

device() {
    timeout 20s adb -s "$ANDROID_SERIAL" "$@"
}

installed_packages() {
    device shell pm list packages --user 0 cc.xlei.fuckipv6.android.handoff | tr -d '\r'
}

no_active_vpn() {
    local dump
    dump=$(device shell dumpsys connectivity) || return 1
    [[ $dump == *'Active default network:'* ]] || return 1
    # Ignore network requests, disconnected VPN profiles, and NOT_VPN capabilities.
    ! grep -Eq '^[[:space:]]*NetworkAgentInfo.*Transports: ([A-Z0-9_]+&)*VPN([&[:space:]]|$)' <<< "$dump"
}

installed=$(installed_packages)
if [[ -n $installed ]]; then
    echo 'Refusing to take over an existing handoff install on Android user 0.' >&2
    exit 1
fi
if ! no_active_vpn; then
    echo 'An Android VPN is active or Android network state could not be verified.' >&2
    exit 1
fi

cleanup() {
    local status=$? installed pkg failed=0
    trap - EXIT
    if installed=$(installed_packages); then
        for pkg in "${packages[@]}"; do
            if grep -Fxq "package:$pkg" <<< "$installed"; then
                device uninstall --user 0 "$pkg" >/dev/null || failed=1
            fi
        done
    else
        failed=1
    fi
    if ! installed=$(installed_packages) || [[ -n $installed ]] || ! no_active_vpn; then
        failed=1
    fi
    if ((failed)); then
        echo 'Android fixture cleanup could not be verified. Reconnect ADB and check the two handoff packages and VPN.' >&2
        ((status != 0)) || status=1
    else
        echo 'Android fixture cleanup verified: handoff packages removed, no active VPN.'
    fi
    exit "$status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$@"
