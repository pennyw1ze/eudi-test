#!/usr/bin/env bash
# Runs the two WSCD apps of the realistic CRESTA test on the phone connected over USB: Alice is
# dev.eudi.wscd on port 4501, Bob is dev.eudi.wscd2 on port 4502. Two apps mean two keystore
# namespaces, hence two attest keys: two Wallet Units on one phone.
#   scripts/cresta-phone.sh start   build if needed, install, start both, forward their ports
#   scripts/cresta-phone.sh stop    stop both and remove the forwards
set -euo pipefail
cd "$(dirname "$0")/.."

ADB="${ADB:-$HOME/Android/Sdk/platform-tools/adb}"
APPS=("dev.eudi.wscd:4501" "dev.eudi.wscd2:4502")

case "${1:-}" in
    start)
        state=$("$ADB" get-state 2>&1 || true)
        if [ "$state" != "device" ]; then
            echo "No authorized phone (adb: $state). Unlock it and accept the USB debugging prompt."
            exit 1
        fi
        for spec in "${APPS[@]}"; do
            pkg=${spec%%:*}
            port=${spec##*:}
            [ -f "wscd-app/build/$pkg/wscd.apk" ] || PACKAGE=$pkg wscd-app/build.sh >/dev/null
            "$ADB" install -r "wscd-app/build/$pkg/wscd.apk" >/dev/null
            "$ADB" shell am force-stop "$pkg" || true
            "$ADB" forward "tcp:$port" "tcp:$port" >/dev/null
            # -w keeps the instrumentation, and so the WSCD server, alive until 'stop'.
            nohup "$ADB" shell am instrument -w -e port "$port" "$pkg/dev.eudi.wscd.WscdInstrumentation" \
                >"wscd-app/build/$pkg.instrument.log" 2>&1 &
            echo "$pkg: WSCD on 127.0.0.1:$port"
        done
        sleep 3
        ;;
    stop)
        for spec in "${APPS[@]}"; do
            pkg=${spec%%:*}
            port=${spec##*:}
            "$ADB" shell am force-stop "$pkg" || true
            "$ADB" forward --remove "tcp:$port" 2>/dev/null || true
        done
        ;;
    *)
        sed -n '2,6p' "$0"
        exit 1
        ;;
esac
