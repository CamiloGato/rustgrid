#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to NDK r28 or newer}"
target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
ndk_bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
abis=("$@")
if ((${#abis[@]} == 0)); then abis=(arm64-v8a x86_64); fi
for abi in "${abis[@]}"; do
  case "$abi" in
    arm64-v8a) target=aarch64-linux-android; api_target=aarch64-linux-android29 ;;
    x86_64) target=x86_64-linux-android; api_target=x86_64-linux-android29 ;;
    *) echo "Unsupported ABI: $abi" >&2; exit 2 ;;
  esac
  upper_target=${target^^}; upper_target=${upper_target//-/_}
  lower_target=${target//-/_}
  export "CC_${lower_target}=$ndk_bin/${api_target}-clang"
  export "AR_${lower_target}=$ndk_bin/llvm-ar"
  export "CARGO_TARGET_${upper_target}_LINKER=$ndk_bin/${api_target}-clang"
  nice -n 10 cargo build --locked --release -p rustgrid-mobile --target "$target"
  mkdir -p "$repo_root/android/app/build/generated/jniLibs/$abi"
  cp "$target_dir/$target/release/librustgrid_mobile.so" "$repo_root/android/app/build/generated/jniLibs/$abi/"
done
nice -n 10 cargo build --locked -p rustgrid-mobile
bindgen_out=$(mktemp -d)
trap 'rm -rf "$bindgen_out"' EXIT
nice -n 10 cargo run --locked -p rustgrid-mobile --features bindgen --bin uniffi-bindgen -- generate --library "$target_dir/debug/librustgrid_mobile.so" --language kotlin --out-dir "$bindgen_out"
generated_dir="$repo_root/android/app/build/generated/uniffi"
rm -rf "$generated_dir"
mkdir -p "$generated_dir"
find "$bindgen_out" -type f -name '*.kt' -exec cp {} "$generated_dir/" \;
sed -i '/^private class JavaLangRefCleaner : UniffiCleaner/i @android.annotation.SuppressLint("NewApi")' "$generated_dir/rustgrid_mobile.kt"
sed -i '/^private class JavaLangRefCleanable(/i @android.annotation.SuppressLint("NewApi")' "$generated_dir/rustgrid_mobile.kt"

# Optional: package server binaries built separately for the remote Linux host.
# Set RUSTGRID_SERVER_ASSETS_DIR to a directory containing
# rustgrid-server-linux-x86_64 and/or rustgrid-server-linux-aarch64.
if [[ -n "${RUSTGRID_SERVER_ASSETS_DIR:-}" ]]; then
  mkdir -p "$repo_root/android/app/build/generated/assets/servers"
  for server in rustgrid-server-linux-x86_64 rustgrid-server-linux-aarch64; do
    if [[ -f "$RUSTGRID_SERVER_ASSETS_DIR/$server" ]]; then
      cp "$RUSTGRID_SERVER_ASSETS_DIR/$server" "$repo_root/android/app/build/generated/assets/servers/"
    fi
  done
fi
