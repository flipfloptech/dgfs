#!/usr/bin/env bash
# Provision the real-world dgfs Incus integration lab:
#   - dgfs-tikv   (10.60.0.10): Real PD + TiKV cluster
#   - dgfs-rustfs (10.60.0.11): Real RustFS S3-compatible object storage
#   - dgfs-nfs    (10.60.0.12): Real Linux kernel NFSv4/v3 server (VM)
#   - dgfs-client (10.60.0.13): Linux 7.4rc5 client (VM) with Local FS + mounted NFS + RustFS S3
set -euo pipefail

NET="dgfs-lab0"
SUBNET="10.60.0.1/24"
VM_IMAGE="${DGFS_LAB_VM_IMAGE:-sqz-y-guest}"
TIKV_VER="${DGFS_TIKV_VERSION:-v8.5.1}"

log() { printf '\033[1;36m[dgfs-lab]\033[0m %s\n' "$*"; }

# 1. Create isolated bridge network if absent.
if ! incus network show "$NET" >/dev/null 2>&1; then
    log "Creating isolated Incus network $NET ($SUBNET)..."
    incus network create "$NET" \
        ipv4.address="$SUBNET" \
        ipv4.nat=true \
        ipv6.address=none
fi

wait_exec() {
    local inst="$1"
    for _ in $(seq 1 60); do
        if incus exec "$inst" -- true >/dev/null 2>&1; then
            return 0
        fi
        sleep 2
    done
    echo "Timed out waiting for $inst agent" >&2
    return 1
}

launch_vm() {
    local name="$1" img="$2" ip="$3" cpus="$4" mem="$5"
    if incus info "$name" >/dev/null 2>&1; then
        log "VM $name already exists — ensuring running"
        incus start "$name" >/dev/null 2>&1 || true
    else
        log "Launching VM $name ($ip, ${cpus} vCPU, ${mem})..."
        incus init "$img" "$name" --vm -c "limits.cpu=$cpus" -c "limits.memory=$mem" -c security.secureboot=false
        incus config device override "$name" eth0 network="$NET" ipv4.address="$ip" 2>/dev/null || \
            incus config device add "$name" eth0 nic network="$NET" name=eth0 ipv4.address="$ip"
        incus start "$name"
    fi
}

# Boot all 5 VMs in parallel (instant btrfs CoW clones from cached sqz-y-guest!).
#   - dgfs-client  (10.60.0.13): HAS Local FS (/var/lib/dgfs-local) + mounted NFS + RustFS S3
#   - dgfs-client2 (10.60.0.14): NO Local FS — sees ONLY shared NFS + RustFS S3!
launch_vm dgfs-tikv    "$VM_IMAGE" 10.60.0.10 2 4GiB
launch_vm dgfs-rustfs  "$VM_IMAGE" 10.60.0.11 2 1GiB
launch_vm dgfs-nfs     "$VM_IMAGE" 10.60.0.12 2 1GiB
launch_vm dgfs-client  "$VM_IMAGE" 10.60.0.13 4 4GiB
launch_vm dgfs-client2 "$VM_IMAGE" 10.60.0.14 2 2GiB

for inst in dgfs-tikv dgfs-rustfs dgfs-nfs dgfs-client dgfs-client2; do
    wait_exec "$inst"
done

# 2. Provision TiKV + PD on dgfs-tikv (10.60.0.10).
log "Provisioning PD + TiKV ($TIKV_VER) on dgfs-tikv..."
incus exec dgfs-tikv -- bash -euo pipefail -c "
mkdir -p /opt/tikv/bin /var/lib/pd /var/lib/tikv
if [[ ! -x /opt/tikv/bin/pd-server ]]; then
    curl -fsSL https://tiup-mirrors.pingcap.com/pd-${TIKV_VER}-linux-amd64.tar.gz | tar -xz -C /opt/tikv/bin
fi
if [[ ! -x /opt/tikv/bin/tikv-server ]]; then
    curl -fsSL https://tiup-mirrors.pingcap.com/tikv-${TIKV_VER}-linux-amd64.tar.gz | tar -xz -C /opt/tikv/bin
fi
cat >/etc/systemd/system/dgfs-pd.service <<'EOF'
[Unit]
Description=TiKV Placement Driver (dgfs-lab)
After=network-online.target
[Service]
ExecStart=/opt/tikv/bin/pd-server --name=pd1 --data-dir=/var/lib/pd --client-urls=http://0.0.0.0:2379 --advertise-client-urls=http://10.60.0.10:2379 --peer-urls=http://0.0.0.0:2380 --advertise-peer-urls=http://10.60.0.10:2380 --initial-cluster=pd1=http://10.60.0.10:2380
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
cat >/etc/tikv.toml <<'EOF'
[storage.block-cache]
capacity = "512MB"
[rocksdb]
max-open-files = 4096
EOF
cat >/etc/systemd/system/dgfs-tikv.service <<'EOF'
[Unit]
Description=TiKV Server (dgfs-lab)
After=dgfs-pd.service
[Service]
ExecStart=/opt/tikv/bin/tikv-server --addr=0.0.0.0:20160 --advertise-addr=10.60.0.10:20160 --data-dir=/var/lib/tikv --pd-endpoints=10.60.0.10:2379 --config=/etc/tikv.toml
Restart=on-failure
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now dgfs-pd.service
sleep 2
systemctl enable --now dgfs-tikv.service
"

# 3. Provision RustFS (S3-compatible object storage) on dgfs-rustfs (10.60.0.11).
log "Provisioning RustFS on dgfs-rustfs..."
incus exec dgfs-rustfs -- bash -euo pipefail -c '
mkdir -p /opt/rustfs /var/lib/rustfs/data
if [[ ! -x /opt/rustfs/rustfs ]]; then
    URL=$(curl -fsSL https://api.github.com/repos/rustfs/rustfs/releases/latest \
        | grep -Eo "https://[^\"]+rustfs-linux-x86_64-(musl|gnu)[^\"]+\.(zip|tar\.gz)" | head -n1 || true)
    if [[ -z "$URL" ]]; then
        URL="https://dl.rustfs.com/artifacts/rustfs/release/rustfs-linux-x86_64-musl-latest.zip"
    fi
    echo "Downloading RustFS from: $URL"
    if [[ "$URL" == *.tar.gz ]]; then
        curl -fsSL "$URL" | tar -xz -C /opt/rustfs
    else
        curl -fsSL "$URL" -o /tmp/rustfs.zip
        python3 -c "import zipfile; zipfile.ZipFile(\"/tmp/rustfs.zip\").extractall(\"/opt/rustfs\")"
        rm -f /tmp/rustfs.zip
    fi
    chmod +x /opt/rustfs/rustfs
fi
cat >/etc/systemd/system/dgfs-rustfs.service <<EOF
[Unit]
Description=RustFS S3 Object Storage (dgfs-lab)
After=network-online.target
[Service]
Environment=RUSTFS_ACCESS_KEY=rustfsadmin
Environment=RUSTFS_SECRET_KEY=rustfsadmin
Environment=RUSTFS_ADDRESS=0.0.0.0:9000
Environment=RUSTFS_CONSOLE_ENABLE=false
ExecStart=/opt/rustfs/rustfs /var/lib/rustfs/data
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now dgfs-rustfs.service
'

# 4. Provision real Linux kernel NFS server on dgfs-nfs (10.60.0.12).
log "Provisioning NFSv4/v3 server on dgfs-nfs..."
incus exec dgfs-nfs -- bash -euo pipefail -c '
if command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm --needed nfs-utils >/dev/null
else
    apt-get update -qq && apt-get install -y -qq nfs-kernel-server >/dev/null
fi
mkdir -p /export/dgfs
chmod 0777 /export/dgfs
echo "/export/dgfs 10.60.0.0/24(rw,sync,no_subtree_check,no_root_squash)" >/etc/exports
systemctl enable --now nfs-server.service
exportfs -ra
'

# 5. Configure dgfs-client (10.60.0.13): Local FS + mounted NFS + RustFS creds + dgfs binary!
log "Configuring dgfs-client (Local FS + mounted NFS + RustFS credentials)..."
incus exec dgfs-client -- bash -euo pipefail -c '
if command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm --needed nfs-utils curl python >/dev/null
else
    apt-get update -qq && apt-get install -y -qq nfs-common curl python3 >/dev/null
fi
mkdir -p /var/lib/dgfs-local /mnt/nfs-backend /mnt/dgfs /etc/dgfs
mountpoint -q /mnt/nfs-backend || mount -t nfs4 10.60.0.12:/export/dgfs /mnt/nfs-backend
printf "rustfsadmin:rustfsadmin\n" >/etc/dgfs/rustfs.cred
chmod 0600 /etc/dgfs/rustfs.cred
'

# 6. Configure dgfs-client2 (10.60.0.14): NO local disk! ONLY shared NFS + RustFS creds!
log "Configuring dgfs-client2 (shared NFS + RustFS ONLY — no local disk)..."
incus exec dgfs-client2 -- bash -euo pipefail -c '
if command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm --needed nfs-utils curl python >/dev/null
else
    apt-get update -qq && apt-get install -y -qq nfs-common curl python3 >/dev/null
fi
rm -rf /var/lib/dgfs-local
mkdir -p /mnt/nfs-backend /mnt/dgfs /etc/dgfs
mountpoint -q /mnt/nfs-backend || mount -t nfs4 10.60.0.12:/export/dgfs /mnt/nfs-backend
printf "rustfsadmin:rustfsadmin\n" >/etc/dgfs/rustfs.cred
chmod 0600 /etc/dgfs/rustfs.cred
'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
if [[ -x "$REPO_ROOT/zig-out/bin/dgfs" ]]; then
    log "Pushing dgfs binary to dgfs-client and dgfs-client2..."
    incus file push "$REPO_ROOT/zig-out/bin/dgfs" dgfs-client/usr/local/bin/dgfs --mode 0755
    incus file push "$REPO_ROOT/zig-out/bin/dgfs" dgfs-client2/usr/local/bin/dgfs --mode 0755
fi

log "Incus lab is UP! Run scripts/incus-lab/verify.sh to run the live federated test."
