#!/bin/bash
# Run nixl_reconnect_repro built by build_nixl.sh for one tag (base | p1 | p2).
#
#   JOBID=<slurm job with 2 EFA nodes> ./run_nixl.sh <tag> [--rounds N]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${JOBID:?set JOBID to a Slurm job that holds two EFA nodes}"
tag="$1"
shift
plugins="$(dirname "$(find "$here/install-$tag" -name 'libplugin_LIBFABRIC.so' | head -1)")"
dir="$here/runs/nixl-$tag-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$dir"
set +e
# Clean LD_LIBRARY_PATH so no other NIXL install is picked up; the binary has an rpath.
env -u LD_LIBRARY_PATH NIXL_PLUGIN_DIR="$plugins" FI_PROVIDER=efa FI_LOG_LEVEL=warn \
    srun --jobid="$JOBID" --overlap -N2 -n2 --ntasks-per-node=1 --label --time=6 \
    "$here/nixl_reconnect_repro-$tag" --dir "$dir" "$@" 2>&1 | tee "$dir/log.txt"
rc=${PIPESTATUS[0]}
set -e
echo "srun exit code: $rc   (log: $dir/log.txt)"
