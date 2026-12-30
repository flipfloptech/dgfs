#!/usr/bin/env bash
# Tear down the dgfs Incus integration lab cleanly.
set -euo pipefail

for inst in dgfs-client2 dgfs-client dgfs-nfs dgfs-rustfs dgfs-tikv; do
    if incus info "$inst" >/dev/null 2>&1; then
        incus delete --force "$inst"
    fi
done
if incus network show dgfs-lab0 >/dev/null 2>&1; then
    incus network delete dgfs-lab0
fi
echo "dgfs-lab torn down."
