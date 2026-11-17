#!/bin/sh
# Builds build/cheatblock for macOS (a universal binary for Apple silicon and Intel).
# Needs the Xcode Command Line Tools:  xcode-select --install
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$ROOT/build"

clang++ -std=c++17 -O2 -Wall -Wextra \
    -arch arm64 -arch x86_64 -mmacosx-version-min=10.15 \
    "$ROOT/src/config.cpp" \
    "$ROOT/src/mac/main.cpp" "$ROOT/src/mac/pf_blocker.cpp" "$ROOT/src/mac/app_killer.cpp" \
    -o "$ROOT/build/cheatblock"

cp "$ROOT/cheatblock.ini" "$ROOT/build/cheatblock.ini"
echo "Built $ROOT/build/cheatblock"
