#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATE_DIR="$ROOT_DIR/rust/omnishield_tunnel"
JNILIBS_DIR="$ROOT_DIR/app/src/main/jniLibs"

NDK_HOME="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK_HOME" ]; then
  SDK_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/opt/android-sdk}}"
  if [ -d "$SDK_HOME/ndk" ]; then
    NDK_HOME="$(find "$SDK_HOME/ndk" -maxdepth 1 -mindepth 1 -type d | sort -V | tail -n 1)"
  fi
fi

if [ -z "$NDK_HOME" ] || [ ! -d "$NDK_HOME" ]; then
  echo "ERROR: Android NDK not found. Set ANDROID_NDK_HOME or install via sdkmanager." >&2
  exit 1
fi

HOST_TAG="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
TOOLCHAIN="$NDK_HOME/toolchains/llvm/prebuilt/$HOST_TAG"
if [ ! -d "$TOOLCHAIN" ]; then
  TOOLCHAIN="$(find "$NDK_HOME/toolchains/llvm/prebuilt" -maxdepth 1 -mindepth 1 -type d | head -n 1)"
fi

API="${ANDROID_API_LEVEL:-24}"
ABIS="${OMNISHIELD_ABIS:-arm64-v8a armeabi-v7a}"

mkdir -p "$JNILIBS_DIR"

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/bin/aarch64-linux-android${API}-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$TOOLCHAIN/bin/armv7a-linux-androideabi${API}-clang"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CC_aarch64_linux_android="$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
export CC_armv7_linux_androideabi="$CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER"
export AR_aarch64_linux_android="$TOOLCHAIN/bin/llvm-ar"
export AR_armv7_linux_androideabi="$TOOLCHAIN/bin/llvm-ar"

for abi in $ABIS; do
  case "$abi" in
    arm64-v8a)
      target="aarch64-linux-android"
      ;;
    armeabi-v7a)
      target="armv7-linux-androideabi"
      ;;
    *)
      echo "ERROR: Unsupported ABI: $abi" >&2
      exit 1
      ;;
  esac

  echo "Building libomnishield_tunnel.so for $abi ($target, API $API, 16KB page-aligned)..."
  cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release --locked --target "$target" 2>/dev/null \
    || cargo build --manifest-path "$CRATE_DIR/Cargo.toml" --release --target "$target"

  mkdir -p "$JNILIBS_DIR/$abi"
  cp "$CRATE_DIR/target/$target/release/libomnishield_tunnel.so" "$JNILIBS_DIR/$abi/libomnishield_tunnel.so"
  ls -lh "$JNILIBS_DIR/$abi/libomnishield_tunnel.so"
done
