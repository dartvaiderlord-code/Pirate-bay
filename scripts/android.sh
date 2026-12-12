#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to NDK r27c or later}"
: "${ANDROID_JAR:=${ANDROID_HOME:-}/platforms/android-35/android.jar}"
: "${BUILD_TOOLS:=${ANDROID_HOME:-}/build-tools/35.0.0}"
export PATH="$BUILD_TOOLS:$PATH"
toolchain="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
mkdir -p build dist
out=$(mktemp -d "$PWD/build/android.XXXXXX")
mkdir -p "$out"/{classes,res/drawable-nodpi,gen,apk,assets}
cp -R android/res/drawable "$out/res/"
cp ui/icon.png "$out/res/drawable-nodpi/icon.png"
cp ui/OFL.txt "$out/assets/"
if [[ -f NOTICE.txt ]]; then cp NOTICE.txt "$out/assets/"; fi
aapt2 compile --dir "$out/res" -o "$out/res.zip"
aapt2 link --custom-package net.piratebay.app -I "$ANDROID_JAR" --manifest android/AndroidManifest.xml --java "$out/gen" \
  -A "$out/assets" -o "$out/app.apk" "$out/res.zip"
javac -encoding UTF-8 --release 8 -classpath "$ANDROID_JAR" -d "$out/classes" \
   "$out/gen/net/piratebay/app/R.java" android/src/net/piratebay/app/*.java
jar cf "$out/classes.jar" -C "$out/classes" .
d8 --release --min-api 26 --lib "$ANDROID_JAR" --output "$out/apk" "$out/classes.jar"
compile_native(){
  local abi=$1 arch=$2 triple=$3
  mkdir -p "$out/apk/lib/$abi"
  GOARCH="$arch" GOOS=android GOARM=7 CGO_ENABLED=1 CC="$toolchain/${triple}26-clang" \
    go build -buildmode=c-shared -trimpath -ldflags="-s -w -extldflags=-Wl,-z,max-page-size=16384" \
    -o "$out/libbay.so" ./cmd/android
  mv "$out/libbay.so" "$out/apk/lib/$abi/"
}
compile_native arm64-v8a arm64 aarch64-linux-android
compile_native armeabi-v7a arm armv7a-linux-androideabi
compile_native x86_64 amd64 x86_64-linux-android
(cd "$out/apk"; zip -q -r "$out/app.apk" classes.dex lib)
zipalign -f -P 16 4 "$out/app.apk" "$out/aligned.apk"
if [[ -z "${BAY_KEYSTORE:-}" ]]; then
  echo 'Unsigned package built. Supply BAY_KEYSTORE and BAY_STORE_PASS to sign.'
  cp "$out/aligned.apk" dist/PirateBay-unsigned.apk
  exit 0
fi
: "${BAY_STORE_PASS:?Keystore password required}"
target=dist/PirateBay-Android.apk
apksigner sign --ks "$BAY_KEYSTORE" --ks-key-alias "${BAY_ALIAS:-bay}" \
  --ks-pass env:BAY_STORE_PASS --key-pass env:BAY_STORE_PASS --out "$target" "$out/aligned.apk"
apksigner verify --verbose --print-certs "$target"
