# dgfs — Distributed Global File System Adjudicated POSIX Conformance Ledger

**Suite:** `tests/posix_conformance.py` + `dgfs-unit` FUSE/POSIX unit tests + 5-VM Incus Live Rig
**Kernel:** Stock Linux ≥ 7.4 (`CONFIG_FUSE_IO_URING=y`, `fuse.enable_uring=Y`, `default_permissions,allow_other`)
**Backends Verified (Zero Mocks):** Local Disk (`ext4`), Real NFSv4 (`dgfs-nfs:/export/dgfs`), Real Object/S3 (`RustFS 1.1.0`)
**Last Verified:** 2026-12-30

## Conformance Matrix

| POSIX Category | `/local` (ext4) | `/nfs` (NFSv4) | `/s3` (RustFS + WAL) | Notes |
|---|---|---|---|---|
| Open/Create flags (`O_CREAT\|O_EXCL`, `O_TRUNC`, `O_APPEND`, `O_DIRECTORY`, `EISDIR`) | PASS | PASS | PASS | `FUSE_ATOMIC_O_TRUNC` handled atomically inside `.open` |
| Permissions, `chmod`, `chown`, `access`, sticky-bit DAC (`uid=2000/2001`) | PASS | PASS | PASS | Enforced via kernel `default_permissions` + TiKV metadata |
| Hard links (`nlink` exactness) & open-unlinked orphan survival | PASS | PASS | PASS | Orphan queue in TiKV reaps native file on final `release` |
| Symlinks (`lstat`/`stat`, `readlink`, `O_NOFOLLOW`, dangling `ENOENT`, `ELOOP`) | PASS | PASS | PASS | Stored in TiKV; zero native symlink dependency |
| Atomic `rename` & `renameat2` (`RENAME_NOREPLACE`, `RENAME_EXCHANGE`, `ENOTEMPTY`, `EISDIR`, `ENOTDIR`, `EINVAL`) | PASS | PASS | PASS | Sorted pessimistic locking of both parent inodes in TiKV |
| Unaligned I/O, zero-extending `ftruncate`, `fallocate(PUNCH_HOLE)`, `lseek(SEEK_DATA/HOLE/ENXIO)`, `copy_file_range` | PASS | PASS | PASS | Cross-backend `copy_file_range` (`/local -> /s3`) also PASS |
| Extended attributes (`XATTR_CREATE`/`EEXIST`, `XATTR_REPLACE`/`ENODATA`, `get`/`list`/`remove`) | PASS | PASS | PASS | Persisted in TiKV `DOMAIN_SLOT` xattr subkeys |
| Timestamps (`utimensat` explicit `atime`/`mtime`, `UTIME_OMIT`) | PASS | PASS | PASS | Nanosecond granularity (`time_gran = 1`) |
| Large directory 220-entry `readdir` pagination & `rmdir` `ENOTEMPTY` | PASS | PASS | PASS | Multi-buffer FUSE `READDIRPLUS` offset pagination |
| Advisory locks (`fcntl` `F_SETLK`/`F_GETLK`/`F_SETLKW`, BSD `flock`) & `statvfs` | PASS | PASS | PASS | Cross-VM distributed lock enforcement verified in Rung 4 |

## Adjudicated Stock-FUSE Kernel Exceptions
- **None required** for all 31/31 conformance categories above (`0` skipped, `0` failed, `0` tripwires fired).
- **Documented Dual-RW Boundary (Charter §7.5):** Direct external non-GFS writes bypassing FUSE cannot participate in GFS advisory locks or atomic cross-directory renames; explicit `gfs-wins` / `external-wins` / `quarantine` policies govern external drift reconciliation.
