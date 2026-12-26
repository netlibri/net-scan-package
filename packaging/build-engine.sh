#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build llama.cpp, the engine that runs Qwen, from its published source, for build-deb.sh to include.
# Usage: packaging/build-engine.sh OUTPUT_DIRECTORY [FOLDER_WITH_FINISHED_BUILD]
set -euo pipefail
umask 022
tag=b13642 sha=01b84718fa9ff0984681594c797fc93ff0af589a1925e4f5e4e433c4ddbb7361
out=$(realpath -m "$1"); mkdir -p "$out"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
src=${2:-}
if [ -z "$src" ]; then
  src=$work/src; mkdir "$src"
  curl -fsSL -o "$work/llama.tar.gz" "https://codeload.github.com/ggml-org/llama.cpp/tar.gz/refs/tags/$tag"
  echo "$sha  $work/llama.tar.gz" | sha256sum -c --quiet
  tar xzf "$work/llama.tar.gz" -C "$src" --strip-components=1
  # One build with a variant for each kind of processor. No web page, no downloading, no encryption library.
  cmake -S "$src" -B "$src/build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DGGML_BACKEND_DL=ON -DGGML_CPU_ALL_VARIANTS=ON \
    -DGGML_NATIVE=OFF -DLLAMA_OPENSSL=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_UI=OFF -DLLAMA_USE_PREBUILT_UI=OFF \
    -DCMAKE_BUILD_RPATH_USE_ORIGIN=ON
  cmake --build "$src/build" -j"$(nproc)" --target llama-server
fi
lib=$out/lib; mkdir -p "$lib"
cp "$src/build/bin/llama-server" "$lib/"
for f in "$src"/build/bin/*.so*; do  # One copy of each library, under the name that the programs ask for.
  [ -L "$f" ] && continue
  name=$(objdump -p "$f" | awk '/SONAME/ {print $2}'); cp "$f" "$lib/${name:-$(basename "$f")}"
done
strip --strip-unneeded "$lib"/*
cp "$src/LICENSE" "$out/copyright"
printf '\nBuilt from https://github.com/ggml-org/llama.cpp tag %s, SHA-256 of the source archive %s, with packaging/build-engine.sh of NetLibri.\n' "$tag" "$sha" >> "$out/copyright"
dpkg --print-architecture > "$out/architecture"
echo "$out"
