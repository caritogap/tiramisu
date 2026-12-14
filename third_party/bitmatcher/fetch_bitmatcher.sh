#!/bin/sh
# Fetches the BitMatcher authors' code (Shi et al., ICDE 2024; https://github.com/wenjunpaper/BitMatcher) and applies our
# patch. The authors' repository has no licence file, so their code is not redistributed here.
# Result: third_party/bitmatcher/{BitMatcher.h, BOBHash.h, params.h}, as compiled into the simulator.
# Usage: third_party/bitmatcher/fetch_bitmatcher.sh [LOCAL_CLONE]   (LOCAL_CLONE: an existing clone, instead of git clone)
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
COMMIT=8e5a28b1b3cb015cc3529c1be6cdb5b34006ffd2   # revision used for the paper
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
if [ -n "$1" ]; then cp -r "$1" "$TMP/repo"; else git clone -q https://github.com/wenjunpaper/BitMatcher "$TMP/repo"; fi
git -C "$TMP/repo" checkout -q "$COMMIT"
unzip -q "$TMP/repo/BitMatcher_ICDE.zip" -d "$TMP/outer"
unzip -q "$TMP/outer/BitMatcher_ICDE/BitMatcher_ICDE_V1.1.zip" -d "$TMP/inner"
SRC=$(find "$TMP/inner" -type d -path "*CPU/Frequency Estimation" | head -1)
cp "$SRC/BitMatcher.h" "$SRC/BOBHash.h" "$SRC/params.h" "$DIR/"
patch -s "$DIR/BitMatcher.h" "$DIR/bitmatcher.patch"
echo "BitMatcher headers ready in $DIR"
