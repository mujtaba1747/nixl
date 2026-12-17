#!/bin/bash
# Build and run the EFA AV-reset POC inside an existing two-node Slurm allocation.
#
#   JOBID=<slurm job with 2 EFA nodes> ./run.sh build
#   JOBID=<...> ./run.sh send|rdma-signal|rdma-reset [--homogeneous]
#
# Needs a filesystem shared by both nodes for the bootstrap files (defaults to this directory).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
EFA="${EFA_PREFIX:-/opt/amazon/efa}"
: "${JOBID:?set JOBID to a Slurm job that holds two EFA nodes}"
SRUN=(srun --jobid="$JOBID" --overlap -N2 -n2 --ntasks-per-node=1)

case "${1:-}" in
build)
    srun --jobid="$JOBID" --overlap -N1 -n1 \
        g++ -std=c++17 -O1 -g -Wall -I"$EFA/include" "$here/efa_av_reset_poc.cpp" \
        -o "$here/efa_av_reset_poc" -L"$EFA/lib" -L"$EFA/lib64" -lfabric \
        -Wl,-rpath,"$EFA/lib" -Wl,-rpath,"$EFA/lib64"
    echo "built $here/efa_av_reset_poc"
    ;;
send | rdma-signal | rdma-reset)
    scenario="$1"
    shift
    dir="$here/runs/$scenario${1:+-${1#--}}-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$dir"
    # FI_LOG_LEVEL=warn shows the provider's "message id has already been processed" line.
    set +e
    FI_PROVIDER=efa FI_LOG_LEVEL=warn "${SRUN[@]}" --label --time=3 \
        "$here/efa_av_reset_poc" --scenario "$scenario" --dir "$dir" "$@" 2>&1 | tee "$dir/log.txt"
    rc=${PIPESTATUS[0]}
    set -e
    echo "srun exit code: $rc   (log: $dir/log.txt)"
    ;;
*)
    echo "usage: JOBID=<id> $0 build | send | rdma-signal | rdma-reset [--homogeneous]" >&2
    exit 2
    ;;
esac
