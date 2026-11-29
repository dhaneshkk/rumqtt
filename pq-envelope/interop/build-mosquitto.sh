#!/usr/bin/env bash
# Build OpenSSL (>= 3.5: ML-KEM, ML-DSA, X25519MLKEM768), cJSON and Eclipse Mosquitto from
# source into PREFIX, for pq-envelope/tests/mosquitto_interop.rs.
#
#   pq-envelope/interop/build-mosquitto.sh /opt/pq-interop
#   export LD_LIBRARY_PATH=/opt/pq-interop/openssl/lib
#   export OPENSSL_BIN=/opt/pq-interop/openssl/bin/openssl
#   export MOSQUITTO_PREFIX=/opt/pq-interop/mosquitto
#   cargo test -p rumqtt-pq-envelope --test mosquitto_interop -- --nocapture
#
# Needs: git, a C toolchain, make, cmake, perl.
set -euo pipefail

PREFIX="${1:-$PWD/.pq-interop}"
OPENSSL_TAG="${OPENSSL_TAG:-openssl-3.6.5}"
MOSQUITTO_TAG="${MOSQUITTO_TAG:-v2.1.4}"
CJSON_TAG="${CJSON_TAG:-v1.7.19}"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}"
SRC="$(mktemp -d)"
trap 'rm -rf "$SRC"' EXIT

echo "==> OpenSSL $OPENSSL_TAG"
git clone -q --depth 1 --branch "$OPENSSL_TAG" https://github.com/openssl/openssl "$SRC/openssl"
(cd "$SRC/openssl" \
  && ./Configure --prefix="$PREFIX/openssl" --libdir=lib no-docs no-tests shared >/dev/null \
  && make -j"$JOBS" >/dev/null \
  && make install_sw install_ssldirs >/dev/null)

echo "==> cJSON $CJSON_TAG"
git clone -q --depth 1 --branch "$CJSON_TAG" https://github.com/DaveGamble/cJSON "$SRC/cjson"
cmake -S "$SRC/cjson" -B "$SRC/cjson/build" -DCMAKE_INSTALL_PREFIX="$PREFIX/cjson" \
  -DENABLE_CJSON_TEST=OFF -DBUILD_SHARED_LIBS=ON \
  -DCMAKE_POLICY_VERSION_MINIMUM=3.5 >/dev/null   # cJSON declares cmake < 3.5; CMake 4 refuses
cmake --build "$SRC/cjson/build" -j "$JOBS" >/dev/null
cmake --install "$SRC/cjson/build" >/dev/null

echo "==> Mosquitto $MOSQUITTO_TAG"
git clone -q --depth 1 --branch "$MOSQUITTO_TAG" https://github.com/eclipse-mosquitto/mosquitto "$SRC/mosquitto"
cmake -S "$SRC/mosquitto" -B "$SRC/mosquitto/build" -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$PREFIX/mosquitto" -DOPENSSL_ROOT_DIR="$PREFIX/openssl" \
  -DCMAKE_PREFIX_PATH="$PREFIX/cjson" \
  -DCMAKE_INSTALL_RPATH="$PREFIX/openssl/lib;$PREFIX/cjson/lib;$PREFIX/mosquitto/lib" \
  -DWITH_TESTS=OFF -DWITH_DOCS=OFF -DWITH_PLUGINS=OFF -DWITH_APPS=OFF \
  -DWITH_CTRL_SHELL=OFF -DWITH_LIB_CPP=OFF >/dev/null
cmake --build "$SRC/mosquitto/build" -j "$JOBS" >/dev/null
cmake --install "$SRC/mosquitto/build" >/dev/null

LD_LIBRARY_PATH="$PREFIX/openssl/lib" "$PREFIX/openssl/bin/openssl" version
"$PREFIX/mosquitto/sbin/mosquitto" -h 2>/dev/null | head -1 || true
cat <<ENV
export LD_LIBRARY_PATH=$PREFIX/openssl/lib
export OPENSSL_BIN=$PREFIX/openssl/bin/openssl
export MOSQUITTO_PREFIX=$PREFIX/mosquitto
ENV
