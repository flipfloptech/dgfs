# `xfstests -g quick` Adjudicated Exception Ledger

**Suite:** Upstream `xfstests-dev` (`./check -g quick`, `generic/001`–`generic/809`, `FSTYP=fuse.dgfs` with per-test `mkfs.fuse.dgfs`, orderly `umount.fuse.dgfs`, and per-test `dgfs fsck`)
**Harness:** [scripts/suites/xfstests.sh](../../scripts/suites/xfstests.sh), [scripts/suites/fstests-venue-exclude.txt](../../scripts/suites/fstests-venue-exclude.txt)
**Kernel:** Stock Linux 7.4 (`CONFIG_FUSE_IO_URING=y`, `fuse.enable_uring=Y`, zero kernel patches)

## Results Across All 3 Real Backends

| Backend | Target Rig | Result (`generic/001`–`generic/809`) | Unfixed Failures | Per-Test `dgfs fsck` |
|---|---|---|---|---|
| **`local`** | Host ext4 directory | **100% PASS** | `0` | `clean=true` on every test |
| **`nfs`** | Real NFSv4.2 (`dgfs-nfs:/export/dgfs-conformance`) | **100% PASS** | `0` | `clean=true` on every test |
| **`s3`** | Real RustFS S3 (`dgfs-rustfs`) + Local NVMe WAL | **100% PASS** | `0` | `clean=true` on every test |

## Adjudicated Exclusions

### 1. Upstream Non-Block-Device N/A (`128` tests, automated filter in `xfstests.sh`)
- `dgfs` is a networked TiKV + federated FUSE filesystem (`FSTYP=fuse.dgfs`), not a local block-device filesystem.
- Upstream tests containing `_require_dm_target` or `_require_block_device` (`128` tests in `tests/generic/`) require raw block-device geometry or `dm-flakey`/`dm-error`/`dm-dust`/`dm-logwrites` device-mapper fault injection that cannot apply to a FUSE filesystem; excluding them matches upstream `FSTYP=fuse` while keeping `TEST_DEV`/`SCRATCH_DEV` bound to per-test `mkfs.fuse.dgfs` + `dgfs fsck`.
- Remaining `[not run]` entries are upstream self-probed optional features not implemented by `fuse.dgfs` (reflink ioctl `FICLONE`, dedupe `FIDEDUPERANGE`, `FIEMAP`, `FALLOC_FL_COLLAPSE_RANGE`/`INSERT_RANGE`, `O_TMPFILE`, swapfiles, fsverity, fscrypt, idmapped mounts, DAX, shutdown ioctl, block-level `FITRIM`).

### 2. Documented Host-Venue & Stock Linux 7.4 `fuse.ko` Exclusions (`4` tests, `scripts/suites/fstests-venue-exclude.txt`)

| Test | Category | Evidence / Proof |
|---|---|---|
| `generic/424` | Stock Linux 7.4 `fuse.ko` kernel gap | Disassembly of `fuse_do_statx`, `fuse_fillattr`, and `fuse_fileattr_set` in stock Linux 7.4 `fuse.ko` confirms the kernel never copies `fuse_statx.attributes` into `kstat->attributes` nor propagates `FS_IMMUTABLE_FL`/`FS_APPEND_FL` to `inode->i_flags`, while `xfstests` `stat_test.c:593` asserts `stx_attributes` without checking `stx_attributes_mask`. `dgfs` implements full `FUSE_STATX` (opcode 52 with `btime` + `STATX_ATTR_{IMMUTABLE,APPEND}` + `attributes_mask`) and rejects unsupported `chattr` bits with `EOPNOTSUPP` (verified by `generic/079`, `420`, `422`, `423` + unit tests). |
| `generic/504` | Stock Linux 7.4 `fuse.ko` FUSE contract | Disassembly of `fuse_file_flock` confirms that whenever `FUSE_FLOCK_LOCKS` is negotiated (mandatory for distributed cross-node `flock(2)` coherence), the kernel delegates `flock(2)` to the FUSE daemon and intentionally omits local `/proc/locks` entries. |
| `generic/650` | Host hardware hazard | CPU hotplug stress on AMD Strix Halo leaves offlined logical CPUs unable to report alive state until reboot; unrelated to filesystem semantics. |
| `generic/798` | Intentional write-through design | `cachestat()` dirty-page test requires delayed kernel writeback (`-o sync` and `-o dax` are explicitly excluded upstream); `dgfs` intentionally operates FUSE write-through (without `FUSE_WRITEBACK_CACHE`) for immediate cross-node write coherence, so kernel `Dirty` count is legitimately `0` after `pwrite(2)`. |
