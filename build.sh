#!/bin/sh
# Builds CheatBlock for macOS (a universal binary for Apple silicon and Intel)
# plus the session installer served by the exam page.
#
#   sh build.sh                              session server http://127.0.0.1:8000
#   sh build.sh http://203.0.113.10:8000      session server baked into the binary
#
# Output:
#   build/cheatblock       command-line tool (sudo ./build/cheatblock)
#   build/cheatblock.pkg   session installer; the exam page serves it as
#                          cheatblock_<token>.pkg (see src/mac/session.h)
#
# Needs the Xcode Command Line Tools:  xcode-select --install
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
SERVER="${1:-http://127.0.0.1:8000}"
mkdir -p "$ROOT/build"

clang++ -std=c++17 -O2 -Wall -Wextra \
    -arch arm64 -arch x86_64 -mmacosx-version-min=10.15 \
    -DCB_SERVER_URL="\"$SERVER\"" \
    "$ROOT/src/config.cpp" \
    "$ROOT/src/mac/main.cpp" "$ROOT/src/mac/enforce.cpp" "$ROOT/src/mac/pf_blocker.cpp" \
    "$ROOT/src/mac/app_killer.cpp" "$ROOT/src/mac/http.cpp" "$ROOT/src/mac/session.cpp" \
    -lcurl \
    -o "$ROOT/build/cheatblock"

cp "$ROOT/cheatblock.ini" "$ROOT/build/cheatblock.ini"

# Session installer: binary -> /Library/Application Support/CheatBlock,
# postinstall starts the session (packaging/macos/scripts/postinstall).
PKGROOT="$ROOT/build/pkgroot"
SCRIPTS="$ROOT/build/pkgscripts"
rm -rf "$PKGROOT" "$SCRIPTS"
mkdir -p "$PKGROOT/Library/Application Support/CheatBlock" "$SCRIPTS"
cp "$ROOT/build/cheatblock" "$PKGROOT/Library/Application Support/CheatBlock/cheatblock"
cp "$ROOT/packaging/macos/scripts/postinstall" "$SCRIPTS/postinstall"
chmod 755 "$SCRIPTS/postinstall" "$PKGROOT/Library/Application Support/CheatBlock/cheatblock"
pkgbuild --quiet --root "$PKGROOT" --scripts "$SCRIPTS" \
    --identifier com.cheatblock.session --version 1.0 --install-location / \
    "$ROOT/build/cheatblock.pkg"
rm -rf "$PKGROOT" "$SCRIPTS"

echo "Built $ROOT/build/cheatblock and $ROOT/build/cheatblock.pkg (session server $SERVER)"
