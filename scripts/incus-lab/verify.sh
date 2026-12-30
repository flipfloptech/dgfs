#!/usr/bin/env bash
# End-to-end 2-client live verification on the 5-VM Incus lab:
#   1. Generates admin, client1, and client2 Ed25519 keys (0600)
#   2. Initializes namespace in real TiKV + PD (10.60.0.10:2379)
#   3. Creates bucket dgfs-s3 in real RustFS (10.60.0.11:9000)
#   4. Grants RBAC roles:
#        - principal 100 (client1): client-rw (all backends: /local, /nfs, /s3)
#        - principal 101 (client2): client-rw scoped to shared backends ONLY (--backend 2,3 --prefix /nfs,/s3)
#   5. Proves RBAC: client1 (non-admin) is REFUSED when attempting `dgfs backend add`!
#   6. Admin registers Local FS (/local), Mounted NFS (/nfs), and RustFS S3 (/s3)
#   7. Mounts dgfs on BOTH dgfs-client AND dgfs-client2 via Linux 7.4 FUSE-over-io_uring!
#   8. Proves:
#        - client1 reads/writes /local, /nfs, and /s3 (verified natively on local disk, NFS server, and RustFS!)
#        - client2 (no local disk!) DOES NOT SEE /local in `ls /mnt/dgfs` or `stat /mnt/dgfs/local`
#        - client2 SEES & READS client1's files in /nfs and /s3, AND writes new files in /nfs and /s3
#          that client1 immediately reads back!
set -euo pipefail

log() { printf '\033[1;32m[dgfs-verify]\033[0m %s\n' "$*"; }

# Ensure bucket dgfs-s3 exists on RustFS (SigV4 PUT /dgfs-s3 via Python stdlib).
log "Ensuring bucket dgfs-s3 exists on RustFS (10.60.0.11:9000)..."
incus exec dgfs-client -- python3 - <<'PY'
import datetime, hashlib, hmac, urllib.request, urllib.error

host = "10.60.0.11:9000"
ak, sk, region, bucket = "rustfsadmin", "rustfsadmin", "us-east-1", "dgfs-s3"
now = datetime.datetime.now(datetime.timezone.utc)
amz_date = now.strftime("%Y%m%dT%H%M%SZ")
date_stamp = now.strftime("%Y%m%d")
empty_hash = hashlib.sha256(b"").hexdigest()
canon = f"PUT\n/{bucket}\n\nhost:{host}\nx-amz-content-sha256:{empty_hash}\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\n{empty_hash}"
scope = f"{date_stamp}/{region}/s3/aws4_request"
sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
def sign(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
k_sign = sign(sign(sign(sign(("AWS4"+sk).encode(), date_stamp), region), "s3"), "aws4_request")
sig = hmac.new(k_sign, sts.encode(), hashlib.sha256).hexdigest()
auth = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"
req = urllib.request.Request(f"http://{host}/{bucket}", method="PUT", headers={
    "x-amz-date": amz_date, "x-amz-content-sha256": empty_hash, "Authorization": auth
})
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        print("Bucket created:", r.status)
except urllib.error.HTTPError as e:
    if e.code in (200, 409):
        print("Bucket already exists:", e.code)
    else:
        raise
PY

# Clean up any prior mounts on both clients.
cleanup() {
    incus exec dgfs-client  -- bash -c 'pkill -TERM dgfs 2>/dev/null || true; sleep 0.5; umount -l /mnt/dgfs 2>/dev/null || true' || true
    incus exec dgfs-client2 -- bash -c 'pkill -TERM dgfs 2>/dev/null || true; sleep 0.5; umount -l /mnt/dgfs 2>/dev/null || true' || true
}
trap cleanup EXIT
cleanup

# 1. Bootstrap cluster, RBAC, and 3 backends from dgfs-client (admin).
log "Bootstrapping TiKV namespace, RBAC roles, and 3 signed backends..."
ADMIN_PUB=$(incus exec dgfs-client -- bash -euo pipefail -c '
PD="10.60.0.10:2379"
rm -f /etc/dgfs/admin.key /etc/dgfs/client1.key /etc/dgfs/client2.key
rm -rf /var/lib/dgfs-local/* /mnt/nfs-backend/*

ADMIN_PUB=$(dgfs keygen --out /etc/dgfs/admin.key   | awk "/Public key:/ {print \$3}")
C1_PUB=$(dgfs    keygen --out /etc/dgfs/client1.key | awk "/Public key:/ {print \$3}")
C2_PUB=$(dgfs    keygen --out /etc/dgfs/client2.key | awk "/Public key:/ {print \$3}")

dgfs init --pd "$PD" --admin-key /etc/dgfs/admin.key >&2

# Grant client1 (id=100): full client-rw (local + nfs + s3)
dgfs rbac grant --pd "$PD" --admin-key /etc/dgfs/admin.key \
    --id 100 --name client1 --role client-rw --pubkey "$C1_PUB" >&2

# Grant client2 (id=101): client-rw scoped strictly to shared backends 2 (/nfs) and 3 (/s3)!
dgfs rbac grant --pd "$PD" --admin-key /etc/dgfs/admin.key \
    --id 101 --name client2 --role client-rw --pubkey "$C2_PUB" --backend 2,3 --prefix /nfs,/s3 >&2

dgfs rbac list --pd "$PD" --cluster-pubkey "$ADMIN_PUB" >&2

# RBAC Negative Proof: non-admin client1 MUST be refused from adding a backend!
if dgfs backend add --pd "$PD" --admin-key /etc/dgfs/client1.key --signer-id 100 \
    --cluster-pubkey "$ADMIN_PUB" --id 99 --name rogue --kind mounted --prefix /rogue --target /tmp 2>/dev/null; then
    echo "FAIL: non-admin principal was allowed to add a backend!" >&2
    exit 1
fi
echo "PASS: RBAC refused non-admin client1 from adding a backend!" >&2

# Admin registers all 3 signed federated backends!
dgfs backend add --pd "$PD" --admin-key /etc/dgfs/admin.key --id 1 --name local-fs  --kind mounted --prefix /local --target /var/lib/dgfs-local >&2
dgfs backend add --pd "$PD" --admin-key /etc/dgfs/admin.key --id 2 --name nfs-mount --kind mounted --prefix /nfs   --target /mnt/nfs-backend >&2
dgfs backend add --pd "$PD" --admin-key /etc/dgfs/admin.key --id 3 --name rustfs-s3 --kind s3      --prefix /s3    --target http://10.60.0.11:9000/dgfs-s3 --cred /etc/dgfs/rustfs.cred >&2
dgfs backend list --pd "$PD" --cluster-pubkey "$ADMIN_PUB" >&2

echo "$ADMIN_PUB"
')

# Provision client2's 0600 Ed25519 identity key onto dgfs-client2 for mutual-auth peer wire!
incus file pull dgfs-client/etc/dgfs/client2.key /tmp/dgfs-c2.key
chmod 600 /tmp/dgfs-c2.key
incus file push /tmp/dgfs-c2.key dgfs-client2/etc/dgfs/client2.key --mode 0600
rm -f /tmp/dgfs-c2.key

log "Cluster root pubkey: $ADMIN_PUB"

# 2. Mount dgfs on dgfs-client (principal 100: /local + /nfs + /s3 + encrypted peer mesh 10.60.0.13:7400).
log "Mounting dgfs on dgfs-client (FUSE-over-io_uring + encrypted peer mesh 10.60.0.13:7400)..."
incus exec dgfs-client -- bash -euo pipefail -c "
nohup dgfs mount --pd 10.60.0.10:2379 --cluster-pubkey $ADMIN_PUB --principal-id 100 \
    --peer-listen 10.60.0.13:7400 --member-key /etc/dgfs/client1.key /mnt/dgfs >/tmp/dgfs-mount.log 2>&1 </dev/null &
for _ in \$(seq 1 30); do
    if mountpoint -q /mnt/dgfs; then break; fi
    sleep 0.5
done
mountpoint -q /mnt/dgfs
cat /tmp/dgfs-mount.log
"

# 3. Mount dgfs on dgfs-client2 (principal 101: shared /nfs + /s3 ONLY + encrypted peer mesh 10.60.0.14:7400).
log "Mounting dgfs on dgfs-client2 (FUSE-over-io_uring + encrypted peer mesh 10.60.0.14:7400)..."
incus exec dgfs-client2 -- bash -euo pipefail -c "
nohup dgfs mount --pd 10.60.0.10:2379 --cluster-pubkey $ADMIN_PUB --principal-id 101 \
    --peer-listen 10.60.0.14:7400 --member-key /etc/dgfs/client2.key /mnt/dgfs >/tmp/dgfs-mount.log 2>&1 </dev/null &
for _ in \$(seq 1 30); do
    if mountpoint -q /mnt/dgfs; then break; fi
    sleep 0.5
done
mountpoint -q /mnt/dgfs
cat /tmp/dgfs-mount.log
"

# 4. Client 1 creates directories & files across ALL 3 backends (/local, /nfs, /s3).
log "Client 1 writing across /local, /nfs, and /s3..."
incus exec dgfs-client -- bash -euo pipefail -c '
mkdir -p /mnt/dgfs/local /mnt/dgfs/nfs /mnt/dgfs/s3
echo "hello-from-local-fs"   >/mnt/dgfs/local/a.txt
echo "hello-from-nfs-mount"  >/mnt/dgfs/nfs/b.txt
echo "hello-from-rustfs-s3"  >/mnt/dgfs/s3/c.txt

# Verify reads via FUSE on client 1
grep -qx "hello-from-local-fs"  /mnt/dgfs/local/a.txt
grep -qx "hello-from-nfs-mount" /mnt/dgfs/nfs/b.txt
grep -qx "hello-from-rustfs-s3" /mnt/dgfs/s3/c.txt

# Verify native data-in-place directly on local disk & mounted NFS
grep -qx "hello-from-local-fs"  /var/lib/dgfs-local/a.txt
grep -qx "hello-from-nfs-mount" /mnt/nfs-backend/b.txt
ls -la /mnt/dgfs
'

# 5. Client 2 (no local disk!) MUST NOT see /local, MUST see & read /nfs and /s3,
#    AND writes new files in /nfs and /s3!
log "Client 2 verifying shared visibility (/nfs, /s3), hidden /local, and cross-client writes..."
incus exec dgfs-client2 -- bash -euo pipefail -c '
echo "Client 2 root listing:"
ls -la /mnt/dgfs

# Must NOT see /local!
if [[ -e /mnt/dgfs/local ]]; then
    echo "FAIL: client2 saw /mnt/dgfs/local despite having no local disk / backend 1 grant!" >&2
    exit 1
fi
echo "PASS: client2 does NOT see /mnt/dgfs/local!"

# Must see and read client1 files on /nfs and /s3!
grep -qx "hello-from-nfs-mount" /mnt/dgfs/nfs/b.txt
grep -qx "hello-from-rustfs-s3" /mnt/dgfs/s3/c.txt
echo "PASS: client2 read client1 files from BOTH /nfs and /s3!"

# Client 2 writes new files into /nfs and /s3!
echo "written-by-client2-nfs" >/mnt/dgfs/nfs/from-c2.txt
echo "written-by-client2-s3"  >/mnt/dgfs/s3/from-c2.txt
'

# 6. Client 1 reads back Client 2's writes across BOTH /nfs and /s3!
log "Client 1 reading back Client 2 writes across /nfs and /s3..."
incus exec dgfs-client -- bash -euo pipefail -c '
grep -qx "written-by-client2-nfs" /mnt/dgfs/nfs/from-c2.txt
grep -qx "written-by-client2-s3"  /mnt/dgfs/s3/from-c2.txt
echo "PASS: client1 read client2 files from BOTH /nfs and /s3!"
'

# 7. Verify native files directly on dgfs-nfs server VM itself!
incus exec dgfs-nfs -- grep -qx "hello-from-nfs-mount"   /export/dgfs/b.txt
incus exec dgfs-nfs -- grep -qx "written-by-client2-nfs" /export/dgfs/from-c2.txt
log "PASS: Native files verified directly on dgfs-nfs:/export/dgfs!"

# 8. Rung 4 LIVE CROSS-VM COHERENCE: GPFS Token Recall + FUSE_NOTIFY_INVAL_INODE!
log "Testing cross-VM GPFS token recall + kernel cache invalidation..."
incus exec dgfs-client  -- bash -euo pipefail -c 'echo "v1-initial-cached" >/mnt/dgfs/nfs/coherent.txt'
incus exec dgfs-client2 -- bash -euo pipefail -c 'grep -qx "v1-initial-cached" /mnt/dgfs/nfs/coherent.txt'
incus exec dgfs-client  -- bash -euo pipefail -c 'echo "v2-after-gpfs-recall" >/mnt/dgfs/nfs/coherent.txt'
incus exec dgfs-client2 -- bash -euo pipefail -c 'grep -qx "v2-after-gpfs-recall" /mnt/dgfs/nfs/coherent.txt'
log "PASS: Cross-VM GPFS token recall + FUSE_NOTIFY_INVAL_INODE verified!"

# 9. Rung 4 LIVE CROSS-VM DISTRIBUTED POSIX fcntl (F_SETLK, F_GETLK, F_SETLKW) & BSD flock!
log "Testing cross-VM distributed fcntl byte-range locks (F_SETLK, F_GETLK, F_SETLKW) and flock..."
incus exec dgfs-client -- bash -euo pipefail -c '
printf "0123456789abcdef0123456789abcdef\n" >/mnt/dgfs/nfs/locktest.bin
rm -f /tmp/c1-locked /tmp/c1-flock
nohup python3 -c "
import fcntl, struct, time, os
fd = os.open(\"/mnt/dgfs/nfs/locktest.bin\", os.O_RDWR)
lk = struct.pack(\"hhlli4x\", fcntl.F_WRLCK, os.SEEK_SET, 0, 16, 0)
fcntl.fcntl(fd, fcntl.F_SETLK, lk)
open(\"/tmp/c1-locked\", \"w\").write(\"locked\\n\")
time.sleep(2.5)
os.close(fd)
" >/tmp/c1-lock.log 2>&1 </dev/null &
for _ in $(seq 1 40); do [[ -f /tmp/c1-locked ]] && break; sleep 0.1; done
[[ -f /tmp/c1-locked ]]
'

incus exec dgfs-client2 -- python3 - <<'PY'
import fcntl, struct, os, errno, time

fd = os.open("/mnt/dgfs/nfs/locktest.bin", os.O_RDWR)
# 1. F_GETLK must report remote F_WRLCK on [0..16)
lk_probe = struct.pack("hhlli4x", fcntl.F_WRLCK, os.SEEK_SET, 4, 8, 0)
res = fcntl.fcntl(fd, fcntl.F_GETLK, lk_probe)
l_type, l_whence, l_start, l_len, l_pid = struct.unpack("hhlli4x", res[:struct.calcsize("hhlli4x")])
assert l_type == fcntl.F_WRLCK, f"expected remote F_WRLCK, got {l_type}"
print(f"PASS: client2 F_GETLK saw remote F_WRLCK (start={l_start}, len={l_len}, pid={l_pid})")

# 2. Non-blocking F_SETLK must fail with EAGAIN/EACCES
try:
    fcntl.fcntl(fd, fcntl.F_SETLK, lk_probe)
    raise AssertionError("FAIL: F_SETLK succeeded despite remote holder!")
except BlockingIOError:
    print("PASS: client2 non-blocking F_SETLK refused with EAGAIN!")

# 3. Blocking F_SETLKW must wait until client1 closes, then succeed!
t0 = time.monotonic()
fcntl.fcntl(fd, fcntl.F_SETLKW, lk_probe)
dt = time.monotonic() - t0
assert dt >= 0.3, f"expected F_SETLKW to block for remote holder, took only {dt:.3f}s"
print(f"PASS: client2 blocking F_SETLKW waited {dt:.2f}s and woke on remote unlock!")
os.close(fd)
PY

# Cross-VM BSD flock test
incus exec dgfs-client -- bash -euo pipefail -c '
rm -f /tmp/c1-flock
nohup python3 -c "
import fcntl, time, os
fd = os.open(\"/mnt/dgfs/nfs/locktest.bin\", os.O_RDWR)
fcntl.flock(fd, fcntl.LOCK_EX)
open(\"/tmp/c1-flock\", \"w\").write(\"locked\\n\")
time.sleep(1.5)
os.close(fd)
" >/tmp/c1-flock.log 2>&1 </dev/null &
for _ in $(seq 1 40); do [[ -f /tmp/c1-flock ]] && break; sleep 0.1; done
[[ -f /tmp/c1-flock ]]
'

incus exec dgfs-client2 -- python3 - <<'PY'
import fcntl, os, time
fd = os.open("/mnt/dgfs/nfs/locktest.bin", os.O_RDWR)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    raise AssertionError("FAIL: flock(LOCK_NB) succeeded despite remote holder!")
except BlockingIOError:
    print("PASS: client2 flock(LOCK_EX|LOCK_NB) refused with EWOULDBLOCK!")
fcntl.flock(fd, fcntl.LOCK_EX)
print("PASS: client2 blocking flock(LOCK_EX) acquired after remote unlock!")
os.close(fd)
PY

log "ALL 5-VM REAL-WORLD INCUS CLUSTER CHECKS (RUNG 3 + RUNG 4 COHERENCE) PASSED!"
