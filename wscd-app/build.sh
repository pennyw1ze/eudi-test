#!/usr/bin/env bash
# Builds the WSCD APK without Gradle: aapt2 -> javac -> d8 -> zipalign -> apksigner.
# Output: build/<package>/wscd.apk, signed with the local debug keystore. PACKAGE=...
# builds a copy under another package name: another app, hence another keystore namespace
# and another attest key, i.e. another Wallet Unit on the same phone.
set -euo pipefail
cd "$(dirname "$0")"

SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
BT="$SDK/build-tools/${BUILD_TOOLS:-36.0.0}"
JAR="$SDK/platforms/${PLATFORM:-android-36}/android.jar"
PACKAGE="${PACKAGE:-dev.eudi.wscd}"
OUT="build/$PACKAGE"

rm -rf "$OUT"
mkdir -p "$OUT/classes" "$OUT/dex"

"$BT/aapt2" link -o "$OUT/unsigned.apk" --manifest AndroidManifest.xml -I "$JAR" \
    --rename-manifest-package "$PACKAGE" --rename-instrumentation-target-package "$PACKAGE"
javac -source 8 -target 8 -bootclasspath "$JAR" -Xlint:-options -d "$OUT/classes" $(find src -name '*.java')
"$BT/d8" --min-api 31 --lib "$JAR" --output "$OUT/dex" $(find "$OUT/classes" -name '*.class')

python3 -I - "$OUT/unsigned.apk" "$OUT/dex/classes.dex" <<'EOF'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "a") as apk:
    apk.write(sys.argv[2], "classes.dex")
EOF

"$BT/zipalign" -f -p 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
"$BT/apksigner" sign --ks "$HOME/.android/debug.keystore" --ks-pass pass:android \
    --key-pass pass:android --ks-key-alias androiddebugkey \
    --out "$OUT/wscd.apk" "$OUT/aligned.apk"
echo "$OUT/wscd.apk"
