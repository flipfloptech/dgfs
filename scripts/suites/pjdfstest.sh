#!/usr/bin/env bash
# Run full upstream pjdfstest against a live 3-backend federated dgfs mount
# (Local Disk + Real NFSv4.2 + Real RustFS S3 + NVMe WAL), targeting `/local`,
# `/nfs`, or `/s3` (or all three via `BACKEND=all`).
#
# Usage:
#   BACKEND=local scripts/suites/pjdfstest.sh
#   BACKEND=nfs   scripts/suites/pjdfstest.sh
#   BACKEND=s3    scripts/suites/pjdfstest.sh
#   BACKEND=all   scripts/suites/pjdfstest.sh
#   BACKEND=s3 PJD_TESTS="chmod chown rename" scripts/suites/pjdfstest.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DGFS_BIN="${DGFS_BIN:-$REPO_ROOT/zig-out/bin/dgfs}"
PJD_DIR="${PJD_DIR:-/build/suites/pjdfstest}"
PD_ADDR="${PD_ADDR:-10.60.0.10:2379}"
NFS_SERVER="${NFS_SERVER:-10.60.0.12}"
NFS_EXPORT="${NFS_EXPORT:-/export/dgfs-conformance}"
S3_URL="${S3_URL:-http://10.60.0.11:9000/dgfs-conformance-s3}"
BACKEND="${BACKEND:-local}"
WORK_ROOT="${WORK_DIR:-/build/tmp/dgfs-suites/pjdfstest}"
PROVE_BIN="$(command -v prove || echo /usr/bin/core_perl/prove)"

log() { printf '[pjd:%s] %s\n' "${CUR_BE:-init}" "$*"; }

DAEMON_PID=""
ACTIVE_MNT=""
ACTIVE_NFS=""

cleanup_one() {
    set +e
    if [ -n "$ACTIVE_MNT" ] && mountpoint -q "$ACTIVE_MNT" 2>/dev/null; then
        sudo fusermount3 -u "$ACTIVE_MNT" 2>/dev/null || sudo umount -l "$ACTIVE_MNT" 2>/dev/null || true
    fi
    if [ -n "$DAEMON_PID" ]; then
        sudo kill -TERM "$DAEMON_PID" 2>/dev/null || true
        sleep 0.3
        sudo kill -KILL "$DAEMON_PID" 2>/dev/null || true
    fi
    if [ -n "$ACTIVE_NFS" ] && mountpoint -q "$ACTIVE_NFS" 2>/dev/null; then
        sudo umount "$ACTIVE_NFS" 2>/dev/null || sudo umount -l "$ACTIVE_NFS" 2>/dev/null || true
    fi
    DAEMON_PID=""
    ACTIVE_MNT=""
    ACTIVE_NFS=""
}
trap cleanup_one EXIT

[ -x "$DGFS_BIN" ] || { echo "missing dgfs binary at $DGFS_BIN (run zig build)" >&2; exit 1; }
[ -x "$PJD_DIR/pjdfstest" ] || { echo "missing pjdfstest at $PJD_DIR/pjdfstest" >&2; exit 1; }

run_backend() {
    local BE="$1"
    CUR_BE="$BE"
    local NS_ID="${NS_ID_OVERRIDE:-$(od -An -N4 -tu4 /dev/urandom | awk '{print 100000000 + ($1 % 2000000000)}')}"
    local WDIR="$WORK_ROOT/$BE"
    local MNT="$WDIR/mnt"
    local LOCAL_DIR="$WDIR/local"
    local NFS_MNT="$WDIR/nfs-backend"
    local WAL_DIR="$WDIR/wal"
    local KEY_DIR="$WDIR/keys"
    local RESULTS="$WDIR/results"

    cleanup_one
    sudo rm -rf "$WDIR"
    mkdir -p "$MNT" "$LOCAL_DIR" "$NFS_MNT" "$WAL_DIR" "$KEY_DIR" "$RESULTS"

    # Write 0600 RustFS S3 credentials
    printf 'rustfsadmin:rustfsadmin\n' > "$KEY_DIR/s3.cred"
    chmod 0600 "$KEY_DIR/s3.cred"

    # Mount real NFSv4.2 export from dgfs-nfs and isolate a clean subdir for this run
    sudo mount -t nfs4 -o proto=tcp,vers=4.2,addr="$NFS_SERVER" "${NFS_SERVER}:${NFS_EXPORT}" "$NFS_MNT"
    ACTIVE_NFS="$NFS_MNT"
    local NFS_SUB="$NFS_MNT/pjd-$NS_ID"
    sudo mkdir -p "$NFS_SUB"
    sudo chmod 0777 "$NFS_SUB"

    log "Bootstrapping 3-backend federated TiKV ns=$NS_ID (/local + /nfs + /s3)..."
    local ADMIN_PUB C1_PUB
    ADMIN_PUB=$("$DGFS_BIN" keygen --out "$KEY_DIR/admin.key" | awk '/Public key:/ {print $3}')
    C1_PUB=$("$DGFS_BIN" keygen --out "$KEY_DIR/client1.key" | awk '/Public key:/ {print $3}')

    "$DGFS_BIN" init --pd "$PD_ADDR" --ns "$NS_ID" --admin-key "$KEY_DIR/admin.key" >/dev/null
    "$DGFS_BIN" rbac grant --pd "$PD_ADDR" --ns "$NS_ID" --admin-key "$KEY_DIR/admin.key" \
        --id 100 --name pjd-client --role client-rw --pubkey "$C1_PUB" >/dev/null
    "$DGFS_BIN" backend add --pd "$PD_ADDR" --ns "$NS_ID" --admin-key "$KEY_DIR/admin.key" \
        --id 1 --name local-pjd --kind mounted --prefix /local --target "$LOCAL_DIR" >/dev/null
    "$DGFS_BIN" backend add --pd "$PD_ADDR" --ns "$NS_ID" --admin-key "$KEY_DIR/admin.key" \
        --id 2 --name nfs-pjd   --kind mounted --prefix /nfs   --target "$NFS_SUB" >/dev/null
    "$DGFS_BIN" backend add --pd "$PD_ADDR" --ns "$NS_ID" --admin-key "$KEY_DIR/admin.key" \
        --id 3 --name s3-pjd    --kind s3      --prefix /s3    --target "$S3_URL" --cred "$KEY_DIR/s3.cred" >/dev/null

    log "Mounting 3-backend dgfs on $MNT (ns=$NS_ID, FUSE-over-io_uring + NVMe WAL)..."
    ACTIVE_MNT="$MNT"
    sudo "$DGFS_BIN" mount --pd "$PD_ADDR" --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" --principal-id 100 \
        --wal-dir "$WAL_DIR" "$MNT" >"$RESULTS/daemon.log" 2>&1 &
    DAEMON_PID=$!

    for _ in $(seq 1 50); do
        if mountpoint -q "$MNT" 2>/dev/null; then break; fi
        sleep 0.1
    done
    mountpoint -q "$MNT" || { cat "$RESULTS/daemon.log" >&2; return 1; }

    sudo mkdir -p "$MNT/local" "$MNT/nfs" "$MNT/s3"
    sudo chmod 0755 "$MNT/local" "$MNT/nfs" "$MNT/s3"

    local RUN_DIR="$MNT/$BE"
    local TARGETS=()
    if [ -n "${PJD_TESTS:-}" ]; then
        for t in $PJD_TESTS; do TARGETS+=("$PJD_DIR/tests/$t"); done
    else
        TARGETS=("$PJD_DIR/tests")
    fi

    log "Running $PROVE_BIN -rv on ${TARGETS[*]} (cwd=$RUN_DIR)..."
    local T0 T1 RC=0
    T0=$(date +%s)
    (cd "$RUN_DIR" && sudo "$PROVE_BIN" -rv --merge "${TARGETS[@]}") >"$RESULTS/run.tap" 2>&1 || RC=$?
    T1=$(date +%s)

    local FOLD='/^\/.*\.t \.\./ { f = $1; sub(root, "", f); next } /^not ok [0-9]+/ { if (($0 ~ /# TODO/) == todo) print f "#" $3 }'
    awk -v root="$PJD_DIR/tests/" -v todo=0 "$FOLD" "$RESULTS/run.tap" | sort -u >"$RESULTS/failures.txt"
    awk -v root="$PJD_DIR/tests/" -v todo=1 "$FOLD" "$RESULTS/run.tap" | sort -u >"$RESULTS/todo.txt"

    local NF NT SUMMARY
    NF=$(grep -c . "$RESULTS/failures.txt" || true)
    NT=$(grep -c . "$RESULTS/todo.txt" || true)
    SUMMARY=$(grep -E '^(Files=|Result:)' "$RESULTS/run.tap" | tr '\n' ' ')
    log "Done in $((T1 - T0))s: prove rc=$RC, $NF failure(s), $NT suite-TODO(s) — $SUMMARY"

    if [ "$NF" -gt 0 ]; then
        log "Failures by category:"
        cut -d/ -f1 "$RESULTS/failures.txt" | sort | uniq -c | sort -rn
        log "First 40 failing subtests:"
        head -n 40 "$RESULTS/failures.txt" | sed 's/^/  /'
    fi

    # Unmount cleanly and run dgfs fsck before tearing down NFS mount!
    if mountpoint -q "$MNT" 2>/dev/null; then
        sudo fusermount3 -u "$MNT" 2>/dev/null || sudo umount -l "$MNT" 2>/dev/null || true
    fi
    if [ -n "$DAEMON_PID" ]; then
        sudo kill -TERM "$DAEMON_PID" 2>/dev/null || true
        sleep 0.3
        sudo kill -KILL "$DAEMON_PID" 2>/dev/null || true
        DAEMON_PID=""
    fi
    ACTIVE_MNT=""

    log "Running dgfs fsck on ns=$NS_ID..."
    local FSCK_RC=0
    sudo "$DGFS_BIN" fsck --pd "$PD_ADDR" --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" || FSCK_RC=$?

    sudo rm -rf "$NFS_SUB"
    cleanup_one
    [ "$RC" -eq 0 ] && [ "$FSCK_RC" -eq 0 ]
}

LIST="$BACKEND"
[ "$BACKEND" = "all" ] && LIST="local nfs s3"

OVERALL=0
for b in $LIST; do
    run_backend "$b" || OVERALL=1
done
exit "$OVERALL"
