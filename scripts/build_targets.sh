#!/bin/bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
scratch=$(realpath -m "${1:-$repo/.run}")
qnx_root=${QNX_ROOT:-$HOME/qnx800}
unset LD_LIBRARY_PATH
# shellcheck disable=SC1091
source "$qnx_root/qnxsdp-env.sh"
build="$scratch/build"
logs="$scratch/logs"
mkdir -p "$build" "$logs"
: > "$logs/build_dualarch.txt"
for workload in workloads/robot-safe-stop workloads/vault-resmgr examples/sensor_echo; do
    {
        printf 'WORKLOAD %s\n' "$workload"
        make -B -C "$repo/$workload" OUT="$build" all armcheck
        printf 'DUAL_ARCH_OK %s x86_64 aarch64le\n' "$workload"
    } 2>&1 | tee -a "$logs/build_dualarch.txt"
done
printf 'DUAL_ARCH_BUILD_OK flags=-Wall,-Wextra,-Werror pulse_size=24\n' | tee -a "$logs/build_dualarch.txt"
