# `pjdfstest` Adjudicated Exception Ledger

**Suite:** Upstream `pjdfstest` (POSIX.1-2008 filesystem compliance suite, `prove -rv /build/suites/pjdfstest/tests`)
**Harness:** [scripts/suites/pjdfstest.sh](../../scripts/suites/pjdfstest.sh)
**Kernel:** Stock Linux 7.4 (`CONFIG_FUSE_IO_URING=y`, `fuse.enable_uring=Y`)
**Backends Verified (3-backend federated mount `/local` + `/nfs` + `/s3`):**
- `/local` (ext4): **8,798 / 8,798 subtests PASS**, `dgfs fsck clean=true`
- `/nfs` (Real NFSv4.2 `dgfs-nfs`): **8,798 / 8,798 subtests PASS**, `dgfs fsck clean=true`
- `/s3` (Real RustFS S3 + Local NVMe WAL): **8,798 / 8,798 subtests PASS**, `dgfs fsck clean=true`
**Total:** **26,394 / 26,394 subtests PASS (100.0%)**

## Adjudicated Exceptions

**None (`0` exceptions, `0` skipped tests, `0` known failures).**
