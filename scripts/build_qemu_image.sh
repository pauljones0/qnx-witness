#!/bin/bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
scratch=$(realpath -m "${1:?usage: build_qemu_image.sh SCRATCH PUBLIC_KEY}")
pubkey=$(realpath "${2:?usage: build_qemu_image.sh SCRATCH PUBLIC_KEY}")
qnx_root=${QNX_ROOT:-$HOME/qnx800}
unset LD_LIBRARY_PATH
# shellcheck disable=SC1091
source "$qnx_root/qnxsdp-env.sh"
export PATH="$qnx_root/host/common/bin:$qnx_root/host/linux/x86_64/usr/bin:/usr/bin:/bin"
name=qnx-witness
image="$scratch/image/$name"
mkdir -p "$image/local/snippets"
cat > "$image/local/snippets/ifs_files.custom" <<EOF
[perms=0555] planner_srv=$scratch/build/planner_srv
[perms=0555] watchdog_probe=$scratch/build/watchdog_probe
[perms=0555] actuator_ctl=$scratch/build/actuator_ctl
[perms=0555] pulse_gen=$scratch/build/pulse_gen
[perms=0555] vault_service=$scratch/build/vault_service
[perms=0555] vault_client=$scratch/build/vault_client
EOF
cd "$image"
mkqnximage --clean --type=qemu --arch=x86_64 --secpol=no \
    --ssh-ident="$pubkey" --sshd-pregen=no --graphics=no \
    --cpu=1 --ram=512M --hostname=qnx-witness --noprompt --force
printf 'IMAGE_BUILD_OK output=%s\n' "$image/output"
