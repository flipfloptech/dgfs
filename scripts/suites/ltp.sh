#!/usr/bin/env bash
# Run upstream LTP (`fs` and/or `syscalls`) via kirk against a live 3-backend
# federated dgfs mount (/local + /nfs + /s3), targeting `BACKEND=local|nfs|s3`.
#
# Usage:
#   BACKEND=local LTP_FILES="fs syscalls" scripts/suites/ltp.sh
#   BACKEND=nfs   LTP_FILES="fs"          scripts/suites/ltp.sh
#   BACKEND=s3    LTP_FILES="fs"          scripts/suites/ltp.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DGFS_BIN="${DGFS_BIN:-$REPO_ROOT/zig-out/bin/dgfs}"
LTP_PREFIX="${LTP_PREFIX:-/build/ltp}"
KIRK_DIR="${KIRK_DIR:-/build/suites/kirk}"
PD_ADDR="${PD_ADDR:-10.60.0.10:2379}"
NFS_SERVER="${NFS_SERVER:-10.60.0.12}"
NFS_EXPORT="${NFS_EXPORT:-/export/dgfs-conformance}"
S3_URL="${S3_URL:-http://10.60.0.11:9000/dgfs-conformance-s3}"
BACKEND="${BACKEND:-local}"
LTP_FILES="${LTP_FILES:-fs syscalls}"
LTP_TIMEOUT_S="${LTP_TIMEOUT_S:-7200}"
LTP_EXEC_TIMEOUT_S="${LTP_EXEC_TIMEOUT_S:-600}"
LTP_TIMEOUT_MUL="${LTP_TIMEOUT_MUL:-4}"
VENUE_SKIP="$REPO_ROOT/scripts/suites/ltp-venue-skip.txt"
WORK_DIR="${WORK_DIR:-/build/tmp/dgfs-suites/ltp-$BACKEND}"
DAEMON_PID=""
ACTIVE_MNT=""
ACTIVE_NFS=""
ACTIVE_NFS_SUB=""

log() { printf '[ltp:%s] %s\n' "$BACKEND" "$*"; }

umount_active() {
    set +e
    if [ -n "$ACTIVE_MNT" ]; then
        # Unmount any nested loopback filesystems left behind if a test (e.g. fs_fill) was SIGKILLed
        awk -v p="$ACTIVE_MNT/" 'index($2, p) == 1 { print $2 }' /proc/mounts | sort -r | while read -r sub; do
            sudo umount -l "$sub" 2>/dev/null || true
        done
        losetup -a 2>/dev/null | grep "$ACTIVE_MNT" | cut -d: -f1 | while read -r ldev; do
            sudo losetup -d "$ldev" 2>/dev/null || true
        done
        if mountpoint -q "$ACTIVE_MNT" 2>/dev/null; then
            sudo fusermount3 -u "$ACTIVE_MNT" 2>/dev/null || sudo umount -l "$ACTIVE_MNT" 2>/dev/null || true
        fi
    fi
    if [ -n "$DAEMON_PID" ]; then
        sudo kill -TERM "$DAEMON_PID" 2>/dev/null || true
        sleep 0.3
        sudo kill -KILL "$DAEMON_PID" 2>/dev/null || true
    fi
    if [ -n "$ACTIVE_NFS_SUB" ] && [ -d "$ACTIVE_NFS_SUB" ]; then
        sudo rm -rf "$ACTIVE_NFS_SUB" 2>/dev/null || true
    fi
    if [ -n "$ACTIVE_NFS" ] && mountpoint -q "$ACTIVE_NFS" 2>/dev/null; then
        sudo umount "$ACTIVE_NFS" 2>/dev/null || sudo umount -l "$ACTIVE_NFS" 2>/dev/null || true
    fi
    DAEMON_PID=""
    ACTIVE_MNT=""
    ACTIVE_NFS=""
    ACTIVE_NFS_SUB=""
}
trap umount_active EXIT

[ -x "$DGFS_BIN" ] || { echo "missing dgfs at $DGFS_BIN" >&2; exit 1; }
[ -d "$LTP_PREFIX/testcases/bin" ] || { echo "missing LTP at $LTP_PREFIX" >&2; exit 1; }
[ -x "$KIRK_DIR/kirk" ] || { echo "missing kirk at $KIRK_DIR/kirk" >&2; exit 1; }

sudo rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/results"

SKIP_LIST="$WORK_DIR/results/venue-skip.list"
grep -v '^#' "$VENUE_SKIP" | awk '{print $1}' | grep . >"$SKIP_LIST" || true

control_on_ext4() {
    local tag="$1" cmd="$2" out="$3"
    local ctl="/build/tmp/dgfs-ltp-ctl-$tag"
    sudo rm -rf "$ctl" && mkdir -p "$ctl" && chmod 1777 "$ctl"
    local rc=0
    (cd "$LTP_PREFIX/testcases/bin" && sudo env --default-signal=INT,QUIT PATH="$LTP_PREFIX/testcases/bin:$PATH" TMPDIR="$ctl" LTPROOT="$LTP_PREFIX" LTP_TIMEOUT_MUL="$LTP_TIMEOUT_MUL" timeout -s KILL "$LTP_EXEC_TIMEOUT_S" sh -c "$cmd" >"$out" 2>&1) || rc=$?
    awk -v p="$ctl/" 'index($2, p) == 1 { print $2 }' /proc/mounts | sort -r | while read -r sub; do
        sudo umount -l "$sub" 2>/dev/null || true
    done
    losetup -a 2>/dev/null | grep "$ctl" | cut -d: -f1 | while read -r ldev; do
        sudo losetup -d "$ldev" 2>/dev/null || true
    done
    sudo rm -rf "$ctl"
    if [ "$rc" = 0 ] || [ "$rc" = 32 ]; then
        echo "ours"
    else
        echo "venue"
    fi
}

OVERALL_RC=0
for SUITE in $LTP_FILES; do
    NS_ID=$(od -An -N4 -tu4 /dev/urandom | awk '{print 100000000 + ($1 % 2000000000)}')
    SDIR="$WORK_DIR/$SUITE"
    MNT="$SDIR/mnt"
    LOCAL_DIR="$SDIR/local"
    NFS_MNT="$SDIR/nfs-backend"
    WAL_DIR="$SDIR/wal"
    KEY_DIR="$SDIR/keys"
    KTMP="$WORK_DIR/results/kirk-$SUITE"
    REPORT="$WORK_DIR/results/ltp-$SUITE.json"
    CONSOLE="$WORK_DIR/results/kirk-$SUITE.console"
    mkdir -p "$MNT" "$LOCAL_DIR" "$NFS_MNT" "$WAL_DIR" "$KEY_DIR" "$KTMP"

    printf 'rustfsadmin:rustfsadmin\n' > "$KEY_DIR/s3.cred"
    chmod 0600 "$KEY_DIR/s3.cred"

    sudo mount -t nfs4 -o proto=tcp,vers=4.2,addr="$NFS_SERVER" "${NFS_SERVER}:${NFS_EXPORT}" "$NFS_MNT"
    ACTIVE_NFS="$NFS_MNT"
    NFS_SUB="$NFS_MNT/ltp-$NS_ID"
    sudo mkdir -p "$NFS_SUB"
    sudo chmod 0777 "$NFS_SUB"
    ACTIVE_NFS_SUB="$NFS_SUB"

    log "=== Suite '$SUITE' on /$BACKEND (3-backend federated mount, ns=$NS_ID) ==="
    ADMIN_PUB=$("$DGFS_BIN" keygen --out "$KEY_DIR/admin.key" | awk '/Public key:/ {print $3}')
    C1_PUB=$("$DGFS_BIN" keygen --out "$KEY_DIR/client1.key" | awk '/Public key:/ {print $3}')
    "$DGFS_BIN" init --pd "$PD_ADDR" --ns "$NS_ID" --admin-key "$KEY_DIR/admin.key" >/dev/null
    "$DGFS_BIN" rbac grant --pd "$PD_ADDR" --ns "$NS_ID" --admin-key "$KEY_DIR/admin.key" \
        --id 100 --name ltp-client --role client-rw --pubkey "$C1_PUB" >/dev/null
    "$DGFS_BIN" backend add --pd "$PD_ADDR" --ns "$NS_ID" --admin-key "$KEY_DIR/admin.key" \
        --id 1 --name local-ltp --kind mounted --prefix /local --target "$LOCAL_DIR" >/dev/null
    "$DGFS_BIN" backend add --pd "$PD_ADDR" --ns "$NS_ID" --admin-key "$KEY_DIR/admin.key" \
        --id 2 --name nfs-ltp   --kind mounted --prefix /nfs   --target "$NFS_SUB" >/dev/null
    "$DGFS_BIN" backend add --pd "$PD_ADDR" --ns "$NS_ID" --admin-key "$KEY_DIR/admin.key" \
        --id 3 --name s3-ltp    --kind s3      --prefix /s3    --target "$S3_URL" --cred "$KEY_DIR/s3.cred" >/dev/null

    ACTIVE_MNT="$MNT"
    sudo "$DGFS_BIN" mount --pd "$PD_ADDR" --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" --principal-id 100 \
        --wal-dir "$WAL_DIR" "$MNT" >"$WORK_DIR/results/daemon-$SUITE.log" 2>&1 &
    DAEMON_PID=$!
    for _ in $(seq 1 50); do
        if mountpoint -q "$MNT" 2>/dev/null; then break; fi
        sleep 0.1
    done
    mountpoint -q "$MNT" || { cat "$WORK_DIR/results/daemon-$SUITE.log" >&2; exit 1; }

    sudo mkdir -p "$MNT/local" "$MNT/nfs" "$MNT/s3"
    # S3 roots default fail-closed to root:root 0700 until root explicitly opens them;
    # open the tested mount prefix to 0755 so LTP's nobody/non-root subtests can traverse TMPDIR.
    sudo chmod 0755 "$MNT/$BACKEND"
    TMP_ON_MNT="$MNT/$BACKEND/ltp"
    sudo mkdir -p "$TMP_ON_MNT"
    sudo chmod 1777 "$TMP_ON_MNT"

    SKIP_ARGS=()
    [ -s "$SKIP_LIST" ] && SKIP_ARGS=(--skip-file "$SKIP_LIST")
    PAT_ARGS=()
    [ -n "${LTP_PATTERN:-}" ] && PAT_ARGS=(--run-pattern "$LTP_PATTERN")

    log "Running kirk --run-suite $SUITE (TMPDIR=$TMP_ON_MNT)..."
    T0=$(date +%s)
    KRC=0
    (ulimit -Sn 1024 2>/dev/null || true; cd "$KIRK_DIR" && sudo env --default-signal=INT,QUIT LTPROOT="$LTP_PREFIX" TMPDIR="$TMP_ON_MNT" LTP_TIMEOUT_MUL="$LTP_TIMEOUT_MUL" \
        timeout -s KILL $((LTP_TIMEOUT_S + 120)) \
        ./kirk --no-colors --tmp-dir "$KTMP" --run-suite "$SUITE" "${PAT_ARGS[@]}" "${SKIP_ARGS[@]}" \
        --json-report "$REPORT" --suite-timeout "$LTP_TIMEOUT_S" --exec-timeout "$LTP_EXEC_TIMEOUT_S") >"$CONSOLE" 2>&1 || KRC=$?
    T1=$(date +%s)

    if [ -s "$REPORT" ]; then
        python3 - "$REPORT" "$WORK_DIR/results/fails-$SUITE.tsv" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
counts = {}
fails = []
for t in r.get("results", []):
    st = t.get("status", "unknown")
    counts[st] = counts.get(st, 0) + 1
    if st in ("fail", "broken", "brok", "timeout", "fail_timeout"):
        tt = t["test"]
        cmd = " ".join([tt.get("command", "")] + list(tt.get("arguments", [])))
        fails.append((t["test_fqn"], st, cmd))
print("  Summary:", counts)
with open(sys.argv[2], "w") as f:
    for fqn, st, cmd in fails:
        f.write(f"{fqn}\t{st}\t{cmd}\n")
PY
    else
        log "WARNING: no JSON report produced (kirk rc=$KRC); tail of console:"
        tail -n 30 "$CONSOLE"
        OVERALL_RC=1
    fi

    OURS_COUNT=0
    VENUE_COUNT=0
    if [ -s "$WORK_DIR/results/fails-$SUITE.tsv" ]; then
        log "Controlling failing tags on ext4..."
        while IFS=$'\t' read -r TAG ST CMD; do
            CTL_OUT="$WORK_DIR/results/ctl-$SUITE-$TAG.out"
            VERDICT=$(control_on_ext4 "$TAG" "$CMD" "$CTL_OUT")
            if [ "$VERDICT" = "venue" ]; then
                VENUE_COUNT=$((VENUE_COUNT + 1))
                printf '  [VENUE] %s (%s)\n' "$SUITE/$TAG" "$ST"
            else
                OURS_COUNT=$((OURS_COUNT + 1))
                printf '  [OURS!] %s (%s) :: %s\n' "$SUITE/$TAG" "$ST" "$CMD"
            fi
        done <"$WORK_DIR/results/fails-$SUITE.tsv"
    fi

    log "Suite '$SUITE' on /$BACKEND finished in $((T1 - T0))s: ours=$OURS_COUNT venue=$VENUE_COUNT"
    [ "$OURS_COUNT" -gt 0 ] && OVERALL_RC=1

    # Unmount dgfs, run fsck while NFS backend is still mounted, then unmount NFS!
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
    sudo timeout 300 "$DGFS_BIN" fsck --pd "$PD_ADDR" --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" || OVERALL_RC=1

    umount_active
done

exit "$OVERALL_RC"
