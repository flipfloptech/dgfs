# LTP (`fs` + `syscalls`) Adjudicated Exception Ledger

**Suite:** Upstream Linux Test Project (`LTP`) executed via `kirk` with differential ext4 control classification
**Harness:** [scripts/suites/ltp.sh](../../scripts/suites/ltp.sh), [scripts/suites/ltp-venue-skip.txt](../../scripts/suites/ltp-venue-skip.txt)
**Kernel:** Stock Linux 7.4 (`CONFIG_FUSE_IO_URING=y`, `fuse.enable_uring=Y`)
**Backends Verified (3-backend federated mount `/local` + `/nfs` + `/s3`):**

| Suite | `/local` (ext4) | `/nfs` (NFSv4.2) | `/s3` (RustFS + NVMe WAL) | Post-Run `dgfs fsck` |
|---|---|---|---|---|
| **`LTP fs`** (73 tests) | **73 / 73 PASS** (`ours=0`) | **73 / 73 PASS** (`ours=0`) | **73 / 73 PASS** (`ours=0`) | `clean=true` (all 3) |
| **`LTP syscalls`** (591 filesystem syscall tests) | **591 / 591 PASS** (`ours=0`) | **591 / 591 PASS** (`ours=0`) | **591 / 591 PASS** (`ours=0`) | `clean=true` (all 3) |

## Adjudicated Host-Venue Exclusions (`dgfs` Defects = `0`)

| Test Tag | Category | Justification |
|---|---|---|
| `setsockopt11` | Host venue hazard (`ltp-venue-skip.txt`) | CVE-2026-53362 kernel socket-buffer RAM exhaustion test; never touches the mounted filesystem and starves co-tenant VMs on the host rig. |

All genuine filesystem defects uncovered during `LTP fs` and `LTP syscalls` (including `chmod`/`fchmod` special-bit preservation, `open`/`creat` `RLIMIT_NOFILE` native fd cache capping, S3 key escaping for control/non-UTF-8 filenames, Unix socket `mknod` `AF_UNIX` `connect02`, `setxattr` ACL equivalence, `utimensat` timestamp rules, and `unlink`/`rename` orphan handling) were reproduced Red → Green in `dgfs-unit` and fixed prior to sign-off (`ours=0` across all three real backends).
