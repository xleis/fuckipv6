#!/usr/bin/env bash
set -euo pipefail

# Build libfuckipv6_android.so and stage it into jniLibs (arm64-v8a by default).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANDROID_SDK="${ANDROID_HOME:-/opt/android-sdk}"
NDK_DIR="${ANDROID_NDK_HOME:-$(ls -1d "${ANDROID_SDK}"/ndk/* 2>/dev/null | sort -V | tail -n 1)}"

if [[ -z "${NDK_DIR}" || ! -d "${NDK_DIR}" ]]; then
  echo "ERROR: Android NDK not found under ${ANDROID_SDK}/ndk (set ANDROID_NDK_HOME)" >&2
  exit 1
fi

ABI="${ANDROID_NATIVE_ABI:-arm64-v8a}"
case "${ABI}" in
  arm64-v8a) TARGET=aarch64-linux-android ;;
  x86_64) TARGET=x86_64-linux-android ;;
  *) echo "ERROR: Unsupported Android native ABI: ${ABI}" >&2; exit 1 ;;
esac
TARGET_UNDERSCORES="${TARGET//-/_}"
TARGET_UPPER="${TARGET_UNDERSCORES^^}"

NDK_BIN="${NDK_DIR}/toolchains/llvm/prebuilt/linux-x86_64/bin"
CLANG="${NDK_BIN}/${TARGET}28-clang"
AR="${NDK_BIN}/llvm-ar"
if [[ ! -x "${CLANG}" ]]; then
  echo "ERROR: Expected NDK clang at ${CLANG}" >&2
  exit 1
fi

PROFILE="${ANDROID_NATIVE_PROFILE:-release}"
CARGO_FLAGS=()
if [[ "${PROFILE}" == "release" ]]; then
  CARGO_FLAGS+=(--release)
fi

RUSTC_BIN="$(rustup which --toolchain stable rustc)"
CARGO_BIN="$(rustup which --toolchain stable cargo)"

echo "[build-android-native] target=${TARGET} profile=${PROFILE} ndk=${NDK_DIR}"
cd "${ROOT_DIR}"
env "CC_${TARGET_UNDERSCORES}=${CLANG}" \
  "AR_${TARGET_UNDERSCORES}=${AR}" \
  "CARGO_TARGET_${TARGET_UPPER}_LINKER=${CLANG}" \
  "RUSTC=${RUSTC_BIN}" \
  "${CARGO_BIN}" build --locked -p fuckipv6-android-bridge --lib --target "${TARGET}" "${CARGO_FLAGS[@]}"

OUT_SO="${ROOT_DIR}/target/${TARGET}/${PROFILE}/libfuckipv6_android.so"
DEST_DIR="${ROOT_DIR}/android/app/src/main/jniLibs/${ABI}"
mkdir -p "${DEST_DIR}"
cp -f "${OUT_SO}" "${DEST_DIR}/libfuckipv6_android.so"
if [[ "${PROFILE}" == "release" && -x "${NDK_BIN}/llvm-strip" ]]; then
  "${NDK_BIN}/llvm-strip" --strip-unneeded "${DEST_DIR}/libfuckipv6_android.so"
fi
echo "[build-android-native] staged $(du -h "${DEST_DIR}/libfuckipv6_android.so" | cut -f1) -> ${DEST_DIR}/libfuckipv6_android.so"
