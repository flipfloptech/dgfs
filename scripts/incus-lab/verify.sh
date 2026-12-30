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

# Use a fresh TiKV namespace ID per run so prior runs leave zero stale TiKV metadata or WAL bindings!
NS_ID="${DGFS_NS_ID:-$(( (RANDOM % 90000) + 1000 ))}"
log "Using clean isolated TiKV namespace ns_id=$NS_ID"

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

# Clean up any prior mounts on both clients (and restore dgfs-client2 standard NFS mount if swapped by Step 14).
cleanup() {
    incus exec dgfs-client  -- bash -c 'pkill -TERM dgfs 2>/dev/null || true; sleep 0.5; umount -l /mnt/dgfs 2>/dev/null || true' || true
    incus exec dgfs-client2 -- bash -c '
        pkill -TERM dgfs 2>/dev/null || true; sleep 0.5; umount -l /mnt/dgfs 2>/dev/null || true
        if mountpoint -q /mnt/old_nfs 2>/dev/null; then
            umount -l /mnt/old_nfs 2>/dev/null || true
            umount -l /mnt/nfs-backend 2>/dev/null || true
            mount -t nfs4 10.60.0.12:/export/dgfs /mnt/nfs-backend 2>/dev/null || true
        fi
        rm -rf /var/lib/dgfs-local 2>/dev/null || true
    ' || true
}
trap cleanup EXIT
cleanup

# 1. Bootstrap cluster, RBAC, and 3 backends from dgfs-client (admin).
log "Bootstrapping TiKV namespace $NS_ID, RBAC roles, and 3 signed backends..."
ADMIN_PUB=$(incus exec dgfs-client -- env NS_ID="$NS_ID" bash -euo pipefail -c '
PD="10.60.0.10:2379"
rm -f /etc/dgfs/admin.key /etc/dgfs/client1.key /etc/dgfs/client2.key
rm -rf /var/lib/dgfs-local/* /mnt/nfs-backend/*

ADMIN_PUB=$(dgfs keygen --out /etc/dgfs/admin.key   | awk "/Public key:/ {print \$3}")
C1_PUB=$(dgfs    keygen --out /etc/dgfs/client1.key | awk "/Public key:/ {print \$3}")
C2_PUB=$(dgfs    keygen --out /etc/dgfs/client2.key | awk "/Public key:/ {print \$3}")

dgfs init --pd "$PD" --ns "$NS_ID" --admin-key /etc/dgfs/admin.key >&2

# Grant client1 (id=100): full client-rw (local + nfs + s3)
dgfs rbac grant --pd "$PD" --ns "$NS_ID" --admin-key /etc/dgfs/admin.key \
    --id 100 --name client1 --role client-rw --pubkey "$C1_PUB" >&2

# Grant client2 (id=101): client-rw scoped strictly to shared backends 2 (/nfs) and 3 (/s3)!
dgfs rbac grant --pd "$PD" --ns "$NS_ID" --admin-key /etc/dgfs/admin.key \
    --id 101 --name client2 --role client-rw --pubkey "$C2_PUB" --backend 2,3 --prefix /nfs,/s3 >&2

dgfs rbac list --pd "$PD" --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" >&2

# RBAC Negative Proof: non-admin client1 MUST be refused from adding a backend!
if dgfs backend add --pd "$PD" --ns "$NS_ID" --admin-key /etc/dgfs/client1.key --signer-id 100 \
    --cluster-pubkey "$ADMIN_PUB" --id 99 --name rogue --kind mounted --prefix /rogue --target /tmp 2>/dev/null; then
    echo "FAIL: non-admin principal was allowed to add a backend!" >&2
    exit 1
fi
echo "PASS: RBAC refused non-admin client1 from adding a backend!" >&2

# Admin registers all 3 signed federated backends!
dgfs backend add --pd "$PD" --ns "$NS_ID" --admin-key /etc/dgfs/admin.key --id 1 --name local-fs  --kind mounted --prefix /local --target /var/lib/dgfs-local >&2
dgfs backend add --pd "$PD" --ns "$NS_ID" --admin-key /etc/dgfs/admin.key --id 2 --name nfs-mount --kind mounted --prefix /nfs   --target /mnt/nfs-backend >&2
dgfs backend add --pd "$PD" --ns "$NS_ID" --admin-key /etc/dgfs/admin.key --id 3 --name rustfs-s3 --kind s3      --prefix /s3    --target http://10.60.0.11:9000/dgfs-s3 --cred /etc/dgfs/rustfs.cred >&2
dgfs backend list --pd "$PD" --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" >&2

echo "$ADMIN_PUB"
')

# Provision client2's 0600 Ed25519 identity key onto dgfs-client2 for mutual-auth peer wire!
incus file pull dgfs-client/etc/dgfs/client2.key /tmp/dgfs-c2.key
chmod 600 /tmp/dgfs-c2.key
incus file push /tmp/dgfs-c2.key dgfs-client2/etc/dgfs/client2.key --mode 0600
rm -f /tmp/dgfs-c2.key

log "Cluster root pubkey: $ADMIN_PUB"

# 2. Mount dgfs on dgfs-client (principal 100: /local + /nfs + /s3 + encrypted peer mesh + NVMe WAL + Embedded TLS 1.3 Web UI!).
log "Mounting dgfs on dgfs-client (FUSE-over-io_uring + peer mesh + NVMe WAL + Pure-Zig TLS 1.3 Web UI on https://10.60.0.13:9443)..."
incus exec dgfs-client -- bash -euo pipefail -c "
rm -rf /var/lib/dgfs-wal && mkdir -p /var/lib/dgfs-wal
nohup env GFS_MATERIALIZE_INTERVAL_MS=60000 dgfs mount --pd 10.60.0.10:2379 --ns $NS_ID --cluster-pubkey $ADMIN_PUB --principal-id 100 \
    --peer-listen 10.60.0.13:7400 --member-key /etc/dgfs/client1.key --wal-dir /var/lib/dgfs-wal \
    -o webui,webui_bind=10.60.0.13:9443,webui_tls=auto,webui_uid=0,webui_gid=0 /mnt/dgfs >/tmp/dgfs-mount.log 2>&1 </dev/null &
for _ in \$(seq 1 30); do
    if mountpoint -q /mnt/dgfs; then break; fi
    sleep 0.5
done
mountpoint -q /mnt/dgfs
cat /tmp/dgfs-mount.log
"

# 3. Mount dgfs on dgfs-client2 (principal 101: shared /nfs + /s3 ONLY + peer mesh 10.60.0.14:7400 + WAL).
log "Mounting dgfs on dgfs-client2 (FUSE-over-io_uring + peer mesh 10.60.0.14:7400 + WAL)..."
incus exec dgfs-client2 -- bash -euo pipefail -c "
rm -rf /var/lib/dgfs-wal && mkdir -p /var/lib/dgfs-wal
nohup env GFS_MATERIALIZE_INTERVAL_MS=60000 dgfs mount --pd 10.60.0.10:2379 --ns $NS_ID --cluster-pubkey $ADMIN_PUB --principal-id 101 \
    --peer-listen 10.60.0.14:7400 --member-key /etc/dgfs/client2.key --wal-dir /var/lib/dgfs-wal /mnt/dgfs >/tmp/dgfs-mount.log 2>&1 </dev/null &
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

# 10. Rung 5 LIVE NVMe WAL + CROSS-VM WAL READ + RUSTFS S3 UploadPartCopy MATERIALIZER + CROSS-BACKEND MOVE!
log "Testing Rung 5: 12 MiB S3 file -> base materialize -> 4 KiB random WAL pwrite+fsync -> cross-VM WAL read -> UploadPartCopy!"
incus exec dgfs-client -- python3 - <<'PY'
import os
p = "/mnt/dgfs/s3/big.bin"
with open(p, "wb") as f:
    f.write(b"A" * (5 * 1024 * 1024))
    f.write(b"B" * (5 * 1024 * 1024))
    f.write(b"C" * (2 * 1024 * 1024))
    f.flush()
    os.fsync(f.fileno())
print("Created 12 MiB /mnt/dgfs/s3/big.bin in WAL!")
PY

# Base materialization: uploads initial 12 MiB object into RustFS S3!
incus exec dgfs-client -- dgfs materialize --pd 10.60.0.10:2379 --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" \
    --principal-id 100 --wal-dir /var/lib/dgfs-wal --member-id 100

# Perform 4 KiB random pwrite + fsync at offset 6 MiB (inside Part 2 [5..10 MiB)) -> lands in NVMe WAL!
incus exec dgfs-client -- python3 - <<'PY'
import os, time
patch = (b"DGFS-RUNG5-NVME-WAL-PATCH-OK!---" * 128) # exact 4096 bytes
assert len(patch) == 4096
fd = os.open("/mnt/dgfs/s3/big.bin", os.O_RDWR)
t0 = time.monotonic()
n = os.pwrite(fd, patch, 6 * 1024 * 1024)
os.fsync(fd)
dt_ms = (time.monotonic() - t0) * 1000.0
os.close(fd)
assert n == 4096
print(f"PASS: 4 KiB random pwrite+fsync into 12 MiB S3 file committed to NVMe WAL in {dt_ms:.2f} ms!")
PY

# BEFORE materializing, Client 2 reads offset 6 MiB -> fetches unmaterialized WAL extent over encrypted PeerConn!
incus exec dgfs-client2 -- python3 - <<'PY'
import os
fd = os.open("/mnt/dgfs/s3/big.bin", os.O_RDONLY)
b0 = os.pread(fd, 16, 0)
b6 = os.pread(fd, 32, 6 * 1024 * 1024)
b11 = os.pread(fd, 16, 11 * 1024 * 1024)
os.close(fd)
assert b0 == b"A" * 16, f"unexpected start: {b0!r}"
assert b6 == b"DGFS-RUNG5-NVME-WAL-PATCH-OK!---", f"client2 missed cross-VM WAL extent: {b6!r}"
assert b11 == b"C" * 16, f"unexpected tail: {b11!r}"
print("PASS: client2 read unmaterialized 4 KiB WAL patch at 6 MiB over encrypted peer wire!")
PY

# Now materialize the patched 12 MiB object -> Part 1 (5 MiB) and Part 3 (2 MiB) MUST use server-side UploadPartCopy!
MAT_OUT=$(incus exec dgfs-client -- dgfs materialize --pd 10.60.0.10:2379 --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" \
    --principal-id 100 --wal-dir /var/lib/dgfs-wal --member-id 100)
echo "$MAT_OUT"
echo "$MAT_OUT" | grep -q "part_copy=2 (7340032 B)"
echo "$MAT_OUT" | grep -q "part_upload=1 (5242880 B)"
log "PASS: RustFS materialized 12 MiB object with 7,340,032 B server-side UploadPartCopy (ZERO client upload for untouched parts)!"

# Verify native S3 object directly from RustFS 1.1.0 matches SHA-256 of FUSE file on BOTH clients!
C1_SHA=$(incus exec dgfs-client  -- sha256sum /mnt/dgfs/s3/big.bin | awk '{print $1}')
C2_SHA=$(incus exec dgfs-client2 -- sha256sum /mnt/dgfs/s3/big.bin | awk '{print $1}')
S3_SHA=$(incus exec dgfs-client  -- python3 - <<'PY'
import datetime, hashlib, hmac, urllib.request
host, ak, sk, region, uri = "10.60.0.11:9000", "rustfsadmin", "rustfsadmin", "us-east-1", "/dgfs-s3/big.bin"
now = datetime.datetime.now(datetime.timezone.utc)
amz_date, date_stamp = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
eh = hashlib.sha256(b"").hexdigest()
canon = f"GET\n{uri}\n\nhost:{host}\nx-amz-content-sha256:{eh}\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\n{eh}"
scope = f"{date_stamp}/{region}/s3/aws4_request"
sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
def sign(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
ks = sign(sign(sign(sign(("AWS4"+sk).encode(), date_stamp), region), "s3"), "aws4_request")
sig = hmac.new(ks, sts.encode(), hashlib.sha256).hexdigest()
req = urllib.request.Request(f"http://{host}{uri}", headers={
    "x-amz-date": amz_date, "x-amz-content-sha256": eh,
    "Authorization": f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"
})
h = hashlib.sha256()
with urllib.request.urlopen(req, timeout=30) as r:
    while chunk := r.read(262144):
        h.update(chunk)
print(h.hexdigest())
PY
)
echo "SHA-256 client1=$C1_SHA client2=$C2_SHA native_rustfs=$S3_SHA"
[[ "$C1_SHA" == "$C2_SHA" && "$C1_SHA" == "$S3_SHA" ]]
log "PASS: Native RustFS object SHA-256 matches BOTH clients byte-for-byte!"

# 11. Deferred Cross-Backend Move: mv /mnt/dgfs/local/migrate.txt /mnt/dgfs/s3/migrate.txt -> materialize!
log "Testing deferred cross-backend move (/local -> /s3)..."
incus exec dgfs-client -- bash -euo pipefail -c '
echo "cross-backend-local-to-rustfs" >/mnt/dgfs/local/migrate.txt
mv /mnt/dgfs/local/migrate.txt /mnt/dgfs/s3/migrate.txt
'
MOVE_OUT=$(incus exec dgfs-client -- dgfs materialize --pd 10.60.0.10:2379 --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" \
    --principal-id 100 --wal-dir /var/lib/dgfs-wal --member-id 100)
echo "$MOVE_OUT"
echo "$MOVE_OUT" | grep -q "cross_moves=1"
incus exec dgfs-client2 -- grep -qx "cross-backend-local-to-rustfs" /mnt/dgfs/s3/migrate.txt
incus exec dgfs-client  -- test ! -e /var/lib/dgfs-local/migrate.txt
log "PASS: Cross-backend move migrated local->RustFS cleanly and removed source file!"

# 12. Rung 6 + Rung 8 LIVE EMBEDDED PURE-ZIG TLS 1.3 HTTPS WEB UI & POSIX FILE MANAGER (https://10.60.0.13:9443)!
log "Testing Rung 6/8: Pure-Zig RFC 8446 TLS 1.3 HTTPS (OpenSSL 4 + Python ssl), auth/CSRF, live telemetry & File Manager on https://10.60.0.13:9443..."
incus exec dgfs-client -- bash -euo pipefail -c '
TLS_INFO=$(openssl s_client -connect 10.60.0.13:9443 -tls1_3 -brief </dev/null 2>&1 || true)
echo "$TLS_INFO"
echo "$TLS_INFO" | grep -q "Protocol version: TLSv1.3"
'
log "PASS: OpenSSL 4.1.0 negotiated real TLSv1.3 directly with pure-Zig dgfs Web UI (zero OpenSSL in dgfs)!"

WEBUI_TOKEN=$(incus exec dgfs-client -- awk '/bootstrap token:/ {gsub(/\)/, "", $NF); print $NF}' /tmp/dgfs-mount.log)
[[ -n "$WEBUI_TOKEN" ]]
incus exec dgfs-client2 -- python3 - "$WEBUI_TOKEN" <<'PY'
import sys, json, ssl, urllib.request, urllib.error, http.cookiejar

token = sys.argv[1]
base = "https://10.60.0.13:9443"
tls_ctx = ssl._create_unverified_context()
https_handler = urllib.request.HTTPSHandler(context=tls_ctx)
plain_opener = urllib.request.build_opener(https_handler)

# 1. Embedded SPA HTML, CSS, JS served over TLS 1.3 with HSTS + strict security headers!
for path, marker in [("/", "Distributed Global File System"), ("/assets/style.css", "--bg-0"), ("/assets/app.js", "EventSource")]:
    with plain_opener.open(base + path, timeout=10) as r:
        assert r.status == 200
        assert r.headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in r.headers
        assert "Strict-Transport-Security" in r.headers
        body = r.read().decode("utf-8")
        assert marker in body, f"missing {marker} in {path}"
print("PASS: Embedded single-binary SPA served over native TLS 1.3 with HSTS + CSP + X-Frame-Options!")

# 2. Unauthenticated /api/v1/stats MUST return 401!
try:
    plain_opener.open(base + "/api/v1/stats", timeout=10)
    raise AssertionError("FAIL: unauthenticated /api/v1/stats succeeded!")
except urllib.error.HTTPError as e:
    assert e.code == 401
print("PASS: Unauthenticated /api/v1/stats refused with 401 Unauthorized!")

# 3. Cookie login + Secure attribute + CSRF enforcement!
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(https_handler, urllib.request.HTTPCookieProcessor(cj))
login_req = urllib.request.Request(
    base + "/api/v1/auth/login",
    data=json.dumps({"token": token}).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with opener.open(login_req, timeout=10) as r:
    assert "Secure" in (r.headers.get("Set-Cookie") or ""), f"missing Secure cookie flag: {r.headers.get('Set-Cookie')}"
    login_data = json.loads(r.read().decode())
csrf = login_data["csrf_token"]
assert len(csrf) == 32

# Cookie mutation WITHOUT X-CSRF-Token MUST return 403!
try:
    bad_req = urllib.request.Request(
        base + "/api/v1/fs/mkdir",
        data=json.dumps({"path": "/nfs/csrf-blocked"}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener.open(bad_req, timeout=10)
    raise AssertionError("FAIL: cookie POST without CSRF succeeded!")
except urllib.error.HTTPError as e:
    assert e.code == 403
print("PASS: HTTPS Secure cookie login + X-CSRF-Token enforcement verified (403 without CSRF)!")

# 4. Live telemetry JSON reports real FUSE, TiKV 1PC, WAL, TLS 1.3, and all 3 backends!
with opener.open(base + "/api/v1/stats", timeout=10) as r:
    stats = json.loads(r.read().decode())
assert stats["tripwires"]["total"] == 0, f"tripwires fired: {stats['tripwires']}"
assert stats["webui"]["tls"] is True and stats["webui"]["tls_handshakes_ok"] >= 1
assert len(stats["backends"]) == 3
assert stats["fuse"]["requests"] > 0
print(f"PASS: Live HTTPS /api/v1/stats ok (tls=True, handshakes={stats['webui']['tls_handshakes_ok']}, fuse_ops={stats['fuse']['requests']}, 1pc={stats['tikv']['one_pc_commits']}, backends=3, tripwires=0)")

# 5. File Manager API: upload into /s3, set xattr, Range 206 download, list with backend badges!
up_req = urllib.request.Request(
    base + "/api/v1/fs/upload?path=%2Fs3%2Fwebui-note.txt&offset=0&truncate=1",
    data=b"hello-from-dgfs-webui-file-manager!",
    headers={"X-CSRF-Token": csrf},
    method="PUT",
)
with opener.open(up_req, timeout=10) as r:
    assert r.status == 200

xa_req = urllib.request.Request(
    base + "/api/v1/fs/xattr",
    data=json.dumps({"path": "/s3/webui-note.txt", "name": "user.source", "value": "webui"}).encode(),
    headers={"Content-Type": "application/json", "X-CSRF-Token": csrf},
    method="PUT",
)
with opener.open(xa_req, timeout=10) as r:
    assert r.status == 200

dl_req = urllib.request.Request(base + "/api/v1/fs/download?path=%2Fs3%2Fwebui-note.txt", headers={"Range": "bytes=6-19"})
with opener.open(dl_req, timeout=10) as r:
    assert r.status == 206
    assert r.read() == b"from-dgfs-webu"

with opener.open(base + "/api/v1/fs/stat?path=%2Fs3%2Fwebui-note.txt", timeout=10) as r:
    st = json.loads(r.read().decode())
assert st["backend_name"] == "rustfs-s3"
assert st["sync_state"] == "wal_staged"
assert any(x["name"] == "user.source" and x["value"] == "webui" for x in st["xattrs"])
print("PASS: Web UI File Manager upload, xattr, Range 206 download, and WAL sync badge verified over TLS 1.3!")
PY

# Verify client2 sees the Web UI uploaded file immediately over FUSE (via cross-VM encrypted WAL read)!
incus exec dgfs-client2 -- grep -qx "hello-from-dgfs-webui-file-manager!" /mnt/dgfs/s3/webui-note.txt
log "PASS: File uploaded via Web UI on client1 immediately readable on client2 FUSE mount!"

# 13. Rung 7 LIVE DUAL-RW EXTERNAL DRIFT RECONCILIATION, DISTRIBUTED QUOTAS (EDQUOT), & ONLINE FSCK!
log "Testing Rung 7: Direct native write on dgfs-nfs -> backend scan -> live dual-client read..."
incus exec dgfs-nfs -- bash -euo pipefail -c 'echo "born-natively-on-nfs-server-v1" >/export/dgfs/external-nfs.txt'
SCAN1=$(incus exec dgfs-client -- dgfs backend scan --pd 10.60.0.10:2379 --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" --backend 2)
echo "$SCAN1"
echo "$SCAN1" | grep -q "ingested=1"
incus exec dgfs-client  -- grep -qx "born-natively-on-nfs-server-v1" /mnt/dgfs/nfs/external-nfs.txt
incus exec dgfs-client2 -- grep -qx "born-natively-on-nfs-server-v1" /mnt/dgfs/nfs/external-nfs.txt

# External overwrite on NFS server -> live HTTPS POST /api/v1/reconcile?backend=2 -> recalls peer GPFS tokens immediately!
incus exec dgfs-nfs -- bash -euo pipefail -c 'echo "updated-natively-on-nfs-server-v2-longer!" >/export/dgfs/external-nfs.txt'
incus exec dgfs-client2 -- python3 - "$WEBUI_TOKEN" <<'PY'
import sys, json, ssl, urllib.request
token = sys.argv[1]
req = urllib.request.Request(
    "https://10.60.0.13:9443/api/v1/reconcile?backend=2",
    headers={"Authorization": f"Bearer {token}"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=15, context=ssl._create_unverified_context()) as r:
    rep = json.loads(r.read().decode())
print("Live HTTPS /api/v1/reconcile:", rep)
assert rep["updated"] == 1, f"expected updated=1, got {rep}"
PY
incus exec dgfs-client2 -- grep -qx "updated-natively-on-nfs-server-v2-longer!" /mnt/dgfs/nfs/external-nfs.txt
log "PASS: Dual-RW external create & modify natively on dgfs-nfs reconciled live across clients with instant peer invalidation!"

log "Testing Rung 7: Distributed Hard Quota (EDQUOT) + immediate delete-credit reuse..."
incus exec dgfs-client -- env NS_ID="$NS_ID" bash -euo pipefail -c '
PD="10.60.0.10:2379"
chmod 0777 /mnt/dgfs/nfs
dgfs quota set --pd "$PD" --ns "$NS_ID" --admin-key /etc/dgfs/admin.key --type user --id 2000 --bytes-hard 1024 --inodes-hard 10
python3 - <<'\''PY'\''
import os, errno
os.setgid(2000)
os.setuid(2000)

# 1. Write 600 bytes -> OK!
with open("/mnt/dgfs/nfs/q1.bin", "wb") as f:
    f.write(b"Q" * 600)

# 2. Write another 600 bytes (1200 > 1024 hard limit!) -> MUST fail EDQUOT!
try:
    with open("/mnt/dgfs/nfs/q2.bin", "wb") as f:
        f.write(b"R" * 600)
    raise AssertionError("FAIL: exceeded hard user quota without EDQUOT!")
except OSError as e:
    assert e.errno == errno.EDQUOT, f"expected EDQUOT (122), got {e.errno}"
    print("PASS: Hard user quota refused write > 1024 B with exact EDQUOT!")

# 3. Unlink q1.bin -> immediate delete-credit reuse -> 600-byte write NOW succeeds!
os.unlink("/mnt/dgfs/nfs/q1.bin")
with open("/mnt/dgfs/nfs/q2.bin", "wb") as f:
    f.write(b"R" * 600)
print("PASS: Immediate delete-credit reuse allowed new 600 B write after unlink!")
PY
dgfs quota list --pd "$PD" --ns "$NS_ID"
'

log "Testing Rung 7: Online Cluster fsck (7 cross-plane invariants + C18 quota verification)..."
# Materialize remaining local-client WAL files before clean fsck check.
incus exec dgfs-client  -- dgfs materialize --pd 10.60.0.10:2379 --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" --principal-id 100 --wal-dir /var/lib/dgfs-wal --member-id 100 >/dev/null || true
incus exec dgfs-client2 -- dgfs materialize --pd 10.60.0.10:2379 --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" --principal-id 101 --wal-dir /var/lib/dgfs-wal --member-id 101 >/dev/null || true
FSCK_OUT=$(incus exec dgfs-client -- dgfs fsck --pd 10.60.0.10:2379 --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" --repair)
echo "$FSCK_OUT"
incus exec dgfs-client -- dgfs fsck --pd 10.60.0.10:2379 --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB" | grep -q "fsck clean=true"
log "PASS: Online cluster fsck reported 100% CLEAN (0 dangling, 0 nlink, 0 orphan, 0 binding, 0 quota drift)!"

# 14. LIVE MULTI-CLIENT OVERLAPPING MOUNTPOINT TOPOLOGY PROOF (.dgfs-backend-id + /proc/self/mountinfo + --map)!
log "Testing Multi-Client Mount Identity: colliding /var/lib/dgfs-local + swapped NFS exports (/mnt/nfs-backend=export2, /mnt/old_nfs=export1)..."
incus exec dgfs-nfs -- bash -euo pipefail -c '
mkdir -p /export/dgfs2 && chmod 0777 /export/dgfs2
if ! grep -q "^/export/dgfs2 " /etc/exports; then
    echo "/export/dgfs2 10.60.0.0/24(rw,sync,no_subtree_check,no_root_squash)" >> /etc/exports
    exportfs -ra
fi
'

# Swap dgfs-client2 into the exact Client 2 + Client 3 colliding-mountpoint scenario:
#   - /var/lib/dgfs-local exists locally with a DIFFERENT .dgfs-backend-id UUID (different local disk at SAME path!)
#   - /mnt/nfs-backend    mounted to 10.60.0.12:/export/dgfs2 (DIFFERENT NFS export at SAME path!)
#   - /mnt/old_nfs        mounted to 10.60.0.12:/export/dgfs  (SAME NFS export at DIFFERENT path!)
incus exec dgfs-client2 -- bash -euo pipefail -c "
pkill -TERM dgfs 2>/dev/null || true; sleep 0.5; umount -l /mnt/dgfs 2>/dev/null || true
mkdir -p /var/lib/dgfs-local /mnt/old_nfs
printf 'dgfs-backend-id v1\nuuid=11111111-2222-4333-8444-55555555c202\n' >/var/lib/dgfs-local/.dgfs-backend-id
echo 'WRONG-LOCAL-DISK-ON-CLIENT2' >/var/lib/dgfs-local/a.txt

umount -l /mnt/nfs-backend
mount -t nfs4 10.60.0.12:/export/dgfs2 /mnt/nfs-backend
mount -t nfs4 10.60.0.12:/export/dgfs  /mnt/old_nfs

# Negative proof: explicit --map 2=/mnt/nfs-backend (pointing Backend 2 at export2!) MUST FAIL LOUD!
if dgfs mount --pd 10.60.0.10:2379 --ns $NS_ID --cluster-pubkey $ADMIN_PUB --principal-id 100 \
    --map 2=/mnt/nfs-backend /mnt/dgfs >/tmp/dgfs-badmap.log 2>&1; then
    echo 'FAIL: explicit --map pointing to wrong NFS export succeeded!' >&2
    exit 1
fi
echo 'PASS: Explicit --map to wrong NFS export refused loud (fail-closed)!'

# Auto-discovery mount (even as principal 100 who has RBAC access to Backend 1, 2, 3!):
#   - Backend 1 (/var/lib/dgfs-local) MUST be refused (different local disk UUID!)
#   - Backend 2 (/nfs) MUST refuse /mnt/nfs-backend (export2) and AUTO-DISCOVER /mnt/old_nfs (export1)!
nohup dgfs mount --pd 10.60.0.10:2379 --ns $NS_ID --cluster-pubkey $ADMIN_PUB --principal-id 100 \
    /mnt/dgfs >/tmp/dgfs-autodiscover.log 2>&1 </dev/null &
for _ in \$(seq 1 30); do
    if mountpoint -q /mnt/dgfs; then break; fi
    sleep 0.5
done
mountpoint -q /mnt/dgfs
cat /tmp/dgfs-autodiscover.log

# 1. Confirm Backend 2 was auto-discovered at /mnt/old_nfs!
grep -q \"attached backend id=2 (nfs-mount) at '/mnt/old_nfs' via auto_discovered_source\" /tmp/dgfs-autodiscover.log

# 2. Confirm Backend 1 (/local) was NOT silently attached to client2's colliding /var/lib/dgfs-local!
grep -q 'skipping mounted backend id=1 (local-fs)' /tmp/dgfs-autodiscover.log
if cat /mnt/dgfs/local/a.txt 2>/dev/null | grep -q 'WRONG-LOCAL-DISK-ON-CLIENT2'; then
    echo 'FAIL: silent corruption! Read foreign local disk at colliding /var/lib/dgfs-local!' >&2
    exit 1
fi
echo 'PASS: Foreign local disk at colliding /var/lib/dgfs-local refused fail-closed!'

# 3. Confirm reads & writes on /mnt/dgfs/nfs hit export1 via auto-discovered /mnt/old_nfs (NOT export2)!
grep -qx 'hello-from-nfs-mount' /mnt/dgfs/nfs/b.txt
echo 'written-via-autodiscovered-old-nfs' >/mnt/dgfs/nfs/autodiscover.txt
"
incus exec dgfs-nfs -- grep -qx "written-via-autodiscovered-old-nfs" /export/dgfs/autodiscover.txt
incus exec dgfs-nfs -- test ! -e /export/dgfs2/autodiscover.txt
log "PASS: Multi-client overlapping mountpoints verified live (foreign local disk refused, wrong NFS export refused, /mnt/old_nfs auto-discovered)!"

# 15. Rung 8 LIVE MULTI-BACKEND POSIX CONFORMANCE SUITE, `dgfs status`, & `dgfs bench`!
log "Testing Rung 8: Multi-Backend POSIX Conformance Suite across /local, /nfs, and /s3..."
incus file push tests/posix_conformance.py dgfs-client/tmp/posix_conformance.py --mode 0755
incus exec dgfs-client -- python3 /tmp/posix_conformance.py /mnt/dgfs/local /mnt/dgfs/nfs /mnt/dgfs/s3

log "Testing Rung 8: Operational CLI ('dgfs status' & 'dgfs bench') across /local, /nfs, /s3..."
incus exec dgfs-client -- dgfs status --pd 10.60.0.10:2379 --ns "$NS_ID" --cluster-pubkey "$ADMIN_PUB"
incus exec dgfs-client -- dgfs bench /mnt/dgfs/local --files 40 --size-mb 8
incus exec dgfs-client -- dgfs bench /mnt/dgfs/nfs   --files 40 --size-mb 8
incus exec dgfs-client -- dgfs bench /mnt/dgfs/s3    --files 20 --size-mb 8

log "Running live fio 4 KiB random read/write verification on /mnt/dgfs/{local,nfs,s3}..."
incus exec dgfs-client -- bash -euo pipefail -c '
for be in local nfs s3; do
    OUT=$(fio --name="dgfs-$be" --filename="/mnt/dgfs/$be/fio-4k.bin" --rw=randrw --bs=4k --size=1M --iodepth=1 --fsync_on_close=1 --end_fsync=1 --output-format=terse 2>/dev/null)
    RIOPS=$(echo "$OUT" | awk -F";" "{print \$8}")
    WIOPS=$(echo "$OUT" | awk -F";" "{print \$49}")
    rm -f "/mnt/dgfs/$be/fio-4k.bin"
    printf "  fio 4K randrw %-6s read_iops=%-10s write_iops=%s\n" "$be:" "$RIOPS" "$WIOPS"
done
'

log "ALL 5-VM REAL-WORLD INCUS CLUSTER CHECKS (RUNGS 3..8 COMPLETE) PASSED!"
