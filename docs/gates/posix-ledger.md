# dgfs — Distributed Global File System Adjudicated POSIX Conformance Ledger

**Suites:** Upstream `pjdfstest` (26,394 subtests across 3 mounts), Upstream `LTP` (`fs` 219/219 + `syscalls` 1,773/1,773 across 3 mounts), Upstream `xfstests -g quick` (`FSTYP=fuse.dgfs` + per-test `mkfs.fuse.dgfs` + per-test `dgfs fsck` across 3 mounts), `dgfs-unit` FUSE/POSIX unit/model/fuzz suite
**Kernel:** Stock Linux ≥ 7.4 (`CONFIG_FUSE_IO_URING=y`, `fuse.enable_uring=Y`, `default_permissions,allow_other`, zero kernel patches)
**Backends Verified (Zero Mocks):** Local Disk (`ext4`), Real NFSv4.2 (`dgfs-nfs:/export/dgfs-conformance`), Real Object/S3 (`RustFS 1.1.0` + Local NVMe `O_DIRECT` WAL)
**Last Verified:** 2027-01-01

## Multi-Backend Conformance Scoreboard

| Conformance Suite | `/local` (ext4) | `/nfs` (NFSv4.2) | `/s3` (RustFS + NVMe WAL) | Post-Run `dgfs fsck` | Exception Ledger |
|---|---|---|---|---|---|
| **`pjdfstest`** (POSIX.1-2008 filesystem semantics) | **8,798 / 8,798 PASS** | **8,798 / 8,798 PASS** | **8,798 / 8,798 PASS** | `clean=true` (all 3) | [pjdfstest-exceptions.md](pjdfstest-exceptions.md) (`0` exceptions) |
| **`LTP fs`** (73 filesystem stress & semantics tests) | **73 / 73 PASS** | **73 / 73 PASS** | **73 / 73 PASS** | `clean=true` (all 3) | [ltp-exceptions.md](ltp-exceptions.md) (`0` exceptions) |
| **`LTP syscalls`** (591 filesystem syscall tests) | **591 / 591 PASS** (`ours=0`) | **591 / 591 PASS** (`ours=0`) | **591 / 591 PASS** (`ours=0`) | `clean=true` (all 3) | [ltp-exceptions.md](ltp-exceptions.md) (`1` host-venue skip) |
| **`xfstests -g quick`** (`generic/001`–`generic/809`) | **PASS** (`0` failures) | **PASS** (`0` failures) | **PASS** (`0` failures) | `clean=true` every test | [fstests-exceptions.md](fstests-exceptions.md) (`4` venue/kernel + `128` dm/blk N/A) |

## Verified Core POSIX Capabilities Across All 3 Real Backends
- **Open/Create/Close & Flags:** `O_CREAT|O_EXCL`, `O_TRUNC` (`FUSE_ATOMIC_O_TRUNC`), `O_APPEND`, `O_DIRECTORY`, `EISDIR`, `ENOTDIR`, `O_NOFOLLOW`, `O_NOATIME`, `O_DIRECT` + buffered coherence.
- **Permissions, Ownership, ACLs & Capabilities:** `chmod`, `chown`, `access`, sticky-bit DAC, `FUSE_POSIX_ACL` (`system.posix_acl_access` / `default` inheritance + mask + `umask` override), `FUSE_HANDLE_KILLPRIV_V2` SUID/SGID/capability clearing across `write`, `truncate`, and `fallocate` (`falloc`/`fpunch`/`fzero`).
- **Initial Mount Permissions (Charter §7.5 & Security Philosophy #4):** POSIX backends (`local`, `nfs`, `smb`) inherit authentic backing `(mode, uid, gid)`; Object/S3 roots & untagged objects default fail-closed to `root:root` (`0:0`, `0700`/`0600`) and honor/persist `x-amz-meta-dgfs-{mode,uid,gid}` (stripping `S_ISUID|S_ISGID` on untrusted external ingest).
- **Links, Orphans, Renames & S3 O(1) Semantics:** Exact `nlink` (`C2`), open-unlinked file and directory orphan queues, `renameat2` (`RENAME_NOREPLACE`, `RENAME_EXCHANGE`, `RENAME_WHITEOUT`), O(1) metadata-only S3 file/directory/exchange renames with collision-safe `revPathIdx` + striped physical-key unlink serialization.
- **Locks & Coherence:** Advisory `fcntl` POSIX (`F_SETLK`/`F_SETLKW`/`F_GETLK`), Linux OFD (`F_OFD_SETLK`/`F_OFD_SETLKW`/`F_OFD_GETLK` with per-`fh` release tracking & async-release linearization), and BSD `flock(2)`.
- **I/O, Extents, Metadata & Capacity:** Unaligned I/O, sparse zero-extending `ftruncate`, `fallocate` (`KEEP_SIZE`, `PUNCH_HOLE`, `ZERO_RANGE`, `ENOSPC`), `lseek(SEEK_DATA/SEEK_HOLE/ENXIO)`, `copy_file_range` (with same-backend O(1) CoW fast path), `FUSE_STATX` (opcode 52 with true `btime`), real backing `fstatfs(2)` capacity in `FUSE_STATFS`, nanosecond `utimensat` preserved across remounts, batched `readdir` pagination, and `FS_IOC_{GET,SET}FLAGS` / `FS_IOC_FS{GET,SET}XATTR` (`IMMUTABLE`/`APPEND`/`NOATIME`/`PROJINHERIT`, strict `EOPNOTSUPP` on unsupported flags).

## Documented Dual-RW Boundary (Charter §7.5)
- Direct external non-GFS writes bypassing FUSE cannot participate in GFS advisory locks or atomic cross-directory renames; explicit per-backend `gfs-wins` / `external-wins` / `quarantine` policies govern external drift reconciliation.
