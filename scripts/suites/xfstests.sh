#!/usr/bin/env bash
# Run upstream xfstests (`-g quick` or `-g auto`) against live dgfs mounts
# backed by `BACKEND=local`, `BACKEND=nfs` (real NFSv4.2), or `BACKEND=s3`
# (real RustFS S3 + NVMe WAL), with `dgfs fsck` automatically checking every test!
#
# Usage:
#   BACKEND=local FSTESTS_ARGS="-g quick" scripts/suites/xfstests.sh
#   BACKEND=nfs   FSTESTS_ARGS="-g quick" scripts/suites/xfstests.sh
#   BACKEND=s3    FSTESTS_ARGS="-g quick" scripts/suites/xfstests.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DGFS_BIN="${DGFS_BIN:-$REPO_ROOT/zig-out/bin/dgfs}"
FSTESTS_DIR="${FSTESTS_DIR:-/build/suites/xfstests-dev}"
PD_ADDR="${PD_ADDR:-10.60.0.10:2379}"
NFS_SERVER="${NFS_SERVER:-10.60.0.12}"
NFS_EXPORT="${NFS_EXPORT:-/export/dgfs-conformance}"
S3_URL="${S3_URL:-http://10.60.0.11:9000/dgfs-conformance-s3}"
BACKEND="${BACKEND:-local}"
WORK_DIR="${WORK_DIR:-/build/suites-disk/dgfs-xfstests-$BACKEND}"
FSTESTS_ARGS="${FSTESTS_ARGS:--g auto}"
VENUE_EXCLUDE="$REPO_ROOT/scripts/suites/fstests-venue-exclude.txt"
SUITES_DIR="$REPO_ROOT/scripts/suites"
NFS_MNT="$WORK_DIR/nfs-backend"
TEST_LOOP=""
SCRATCH_LOOP=""

log() { printf '[xfstests:%s] %s\n' "$BACKEND" "$*"; }

cleanup() {
    set +e
    for m in "$WORK_DIR/mnt-test" "$WORK_DIR/mnt-scratch"; do
        if mountpoint -q "$m" 2>/dev/null; then
            sudo fusermount3 -u "$m" 2>/dev/null || sudo umount -l "$m" 2>/dev/null || true
        fi
    done
    for pfile in "$WORK_DIR"/sets/*/pid*; do
        [ -f "$pfile" ] || continue
        p=$(cat "$pfile" 2>/dev/null || true)
        [ -n "$p" ] && sudo kill -TERM "$p" 2>/dev/null || true
    done
    sleep 0.3
    [ -n "$TEST_LOOP" ] && sudo losetup -d "$TEST_LOOP" 2>/dev/null || true
    [ -n "$SCRATCH_LOOP" ] && sudo losetup -d "$SCRATCH_LOOP" 2>/dev/null || true
    if [ -d "$NFS_MNT" ] && mountpoint -q "$NFS_MNT" 2>/dev/null; then
        sudo rm -rf "$NFS_MNT"/xfs-* 2>/dev/null || true
        sudo umount "$NFS_MNT" 2>/dev/null || sudo umount -l "$NFS_MNT" 2>/dev/null || true
    fi
    sudo rm -f /sbin/mount.fuse.dgfs /sbin/umount.fuse /sbin/mkfs.fuse.dgfs /sbin/fsck.fuse.dgfs /run/dgfs-fstests.env
}
trap cleanup EXIT

[ -x "$DGFS_BIN" ] || { echo "missing dgfs at $DGFS_BIN" >&2; exit 1; }
[ -x "$FSTESTS_DIR/check" ] || { echo "missing xfstests at $FSTESTS_DIR/check" >&2; exit 1; }

for u in fsgqa 123456-fsgqa fsgqa2; do
    id "$u" >/dev/null 2>&1 || sudo useradd -m "$u"
done

for m in "$WORK_DIR/mnt-test" "$WORK_DIR/mnt-scratch" "$NFS_MNT"; do
    sudo fusermount3 -u "$m" 2>/dev/null || sudo umount -l "$m" 2>/dev/null || true
done
sudo rm -rf "$WORK_DIR"
sudo mkdir -p "$WORK_DIR/sets" "$WORK_DIR/mnt-test" "$WORK_DIR/mnt-scratch" "$WORK_DIR/results" "$NFS_MNT"
sudo chown -R "$(id -u):$(id -g)" "$WORK_DIR"
od -An -N4 -tu4 /dev/urandom | awk '{print 100000000 + ($1 % 2000000000)}' > "$WORK_DIR/ns.seq"

if [ "$BACKEND" = "nfs" ]; then
    sudo mount -t nfs4 -o proto=tcp,vers=4.2,addr="$NFS_SERVER" "${NFS_SERVER}:${NFS_EXPORT}" "$NFS_MNT"
fi

# Sparse 64 MiB placeholder block devices satisfy xfstests' generic `-b` checks
# while all actual metadata lives in TiKV and all data lives on $BACKEND!
truncate -s 64M "$WORK_DIR/test.loop" "$WORK_DIR/scratch.loop"
TEST_LOOP=$(sudo losetup -f --show "$WORK_DIR/test.loop")
SCRATCH_LOOP=$(sudo losetup -f --show "$WORK_DIR/scratch.loop")

sudo tee /run/dgfs-fstests.env >/dev/null <<ENV
DGFS_BIN=$DGFS_BIN
WORK_DIR=$WORK_DIR
PD_ADDR=$PD_ADDR
BACKEND=$BACKEND
NFS_MNT=$NFS_MNT
S3_URL=$S3_URL
AWS_BIN=$(command -v aws || echo aws)
TEST_LOOP=$TEST_LOOP
SCRATCH_LOOP=$SCRATCH_LOOP
ENV

sudo ln -sf "$SUITES_DIR/mount.fuse.dgfs" /sbin/mount.fuse.dgfs
sudo ln -sf "$SUITES_DIR/umount.fuse.dgfs" /sbin/umount.fuse
sudo ln -sf "$SUITES_DIR/mkfs.fuse.dgfs" /sbin/mkfs.fuse.dgfs
sudo ln -sf "$SUITES_DIR/fsck.fuse.dgfs" /sbin/fsck.fuse.dgfs

log "Formatting TEST ($TEST_LOOP) and SCRATCH ($SCRATCH_LOOP) on backend='$BACKEND'..."
sudo /sbin/mkfs.fuse.dgfs "$TEST_LOOP"
sudo /sbin/mkfs.fuse.dgfs "$SCRATCH_LOOP"

cat > "$WORK_DIR/local.config" <<CFG
export FSTYP=fuse.dgfs
export TEST_DEV=$TEST_LOOP
export TEST_DIR=$WORK_DIR/mnt-test
export SCRATCH_DEV=$SCRATCH_LOOP
export SCRATCH_MNT=$WORK_DIR/mnt-scratch
export RESULT_BASE=$WORK_DIR/results
export MKFS_OPTIONS="-f"
CFG

EXCL_FILE="$WORK_DIR/exclude.txt"
grep -v '^#' "$VENUE_EXCLUDE" | awk '{print $1}' | grep . >"$EXCL_FILE" || true
# dgfs is a networked TiKV + federated FUSE filesystem (FSTYP=fuse.dgfs), NOT a local
# block-device filesystem: exclude upstream tests requiring raw block-device or
# device-mapper fault injection (`_require_dm_target` / `_require_block_device`),
# matching upstream `FSTYP=fuse` while preserving per-test `mkfs.fuse.dgfs` + `dgfs fsck`!
grep -rlE '_require_dm_target|_require_block_device' "$FSTESTS_DIR/tests/generic/" 2>/dev/null \
    | sed "s|$FSTESTS_DIR/tests/||" | sort -u >>"$EXCL_FILE" || true
if [ "${MIN_SEQ:-0}" -gt 0 ]; then
    awk -v min="$MIN_SEQ" '$1 ~ /^[0-9]+$/ && ($1 + 0) < min { printf "generic/%s\n", $1 }' \
        "$FSTESTS_DIR/tests/generic/group.list" >>"$EXCL_FILE" || true
fi
sort -u -o "$EXCL_FILE" "$EXCL_FILE"
log "Exclude list: $(wc -l < "$EXCL_FILE") entries (venue + block-device/dm-* N/A)"

log "Running xfstests check $FSTESTS_ARGS (backend=$BACKEND)..."
T0=$(date +%s)
RC=0
# shellcheck disable=SC2086
(cd "$FSTESTS_DIR" && sudo env LIBMOUNT_FORCE_MOUNT2=always HOST_OPTIONS="$WORK_DIR/local.config" ./check -E "$EXCL_FILE" $FSTESTS_ARGS) >"$WORK_DIR/results/check.log" 2>&1 || RC=$?
T1=$(date +%s)

log "Done in $((T1 - T0))s (rc=$RC):"
tail -n 35 "$WORK_DIR/results/check.log"
exit "$RC"
