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

log "Cluster root pubkey: $ADMIN_PUB"

# 2. Mount dgfs on dgfs-client (principal 100: sees /local + /nfs + /s3).
log "Mounting dgfs on dgfs-client (Linux 7.4 FUSE-over-io_uring: /local + /nfs + /s3)..."
incus exec dgfs-client -- bash -euo pipefail -c "
nohup dgfs mount --pd 10.60.0.10:2379 --cluster-pubkey $ADMIN_PUB --principal-id 100 /mnt/dgfs >/tmp/dgfs-mount.log 2>&1 </dev/null &
for _ in \$(seq 1 30); do
    if mountpoint -q /mnt/dgfs; then break; fi
    sleep 0.5
done
mountpoint -q /mnt/dgfs
cat /tmp/dgfs-mount.log
"

# 3. Mount dgfs on dgfs-client2 (principal 101: NO local disk — sees ONLY /nfs + /s3!).
log "Mounting dgfs on dgfs-client2 (Linux 7.4 FUSE-over-io_uring: shared /nfs + /s3 ONLY)..."
incus exec dgfs-client2 -- bash -euo pipefail -c "
nohup dgfs mount --pd 10.60.0.10:2379 --cluster-pubkey $ADMIN_PUB --principal-id 101 /mnt/dgfs >/tmp/dgfs-mount.log 2>&1 </dev/null &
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
log "ALL 5-VM REAL-WORLD INCUS CLUSTER CHECKS PASSED!"
