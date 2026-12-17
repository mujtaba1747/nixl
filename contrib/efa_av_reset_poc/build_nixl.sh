#!/bin/bash
# Build one NIXL source tree (LIBFABRIC plugin only) into its own prefix, then build
# nixl_reconnect_repro against it. Run on a compute node (e.g. through srun).
#
#   ./build_nixl.sh <tag> <nixl source dir>
#
# Installs into $here/install-<tag>; builds in /tmp/efa-av-poc-<tag> (node-local).
# The CUDA, meson/ninja and Abseil paths below are site-specific; adjust them for your hosts.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tag="$1"
src="$(cd "$2" && pwd)"
prefix="$here/install-$tag"
build="/tmp/efa-av-poc-$tag"

# Point CUDA_HOME, PATH (meson, ninja) and PKG_CONFIG_PATH (Abseil) at your installs first.
export CUDA_HOME="${CUDA_HOME:-/usr/local/cuda}"
export PATH="$CUDA_HOME/bin:$PATH"

if [ ! -f "$build/build.ninja" ]; then
    meson setup "$build" "$src" --prefix="$prefix" --buildtype=release \
        -Dlibfabric_path=/opt/amazon/efa -Denable_plugins=LIBFABRIC \
        -Dbuild_tests=false -Dbuild_examples=false
fi
ninja -C "$build" install > "$here/build-$tag.log" 2>&1 || { tail -40 "$here/build-$tag.log"; exit 1; }

libdir="$(dirname "$(find "$prefix" -name 'libnixl.so' | head -1)")"
g++ -std=c++20 -O1 -g -Wall -I"$prefix/include" "$here/nixl_reconnect_repro.cpp" \
    -o "$here/nixl_reconnect_repro-$tag" -L"$libdir" -lnixl -lnixl_build -lserdes \
    -Wl,-rpath,"$libdir"
echo "built $here/nixl_reconnect_repro-$tag (plugins: $(find "$prefix" -name 'libplugin_LIBFABRIC.so'))"
