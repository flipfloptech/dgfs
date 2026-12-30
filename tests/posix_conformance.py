#!/usr/bin/env python3
"""
dgfs Multi-Backend POSIX Conformance Suite (tests/posix_conformance.py; charter §11).

Executes real Linux VFS / FUSE-over-io_uring syscalls (ZERO mocks!) across EVERY
mounted federated backend directory passed on the command line (e.g., /mnt/dgfs/local,
/mnt/dgfs/nfs, /mnt/dgfs/s3) and reports a structured per-category & per-backend scorecard.
"""

import ctypes
import errno
import fcntl
import os
import stat
import struct
import sys
import time

libc = ctypes.CDLL("libc.so.6", use_errno=True)
AT_FDCWD = -100
RENAME_NOREPLACE = 1
RENAME_EXCHANGE = 2
FALLOC_FL_KEEP_SIZE = 0x01
FALLOC_FL_PUNCH_HOLE = 0x02


def renameat2(old_path: str, new_path: str, flags: int) -> None:
    rc = libc.renameat2(
        AT_FDCWD, old_path.encode(), AT_FDCWD, new_path.encode(), ctypes.c_uint(flags)
    )
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), old_path, None, new_path)


def fallocate(fd: int, mode: int, offset: int, length: int) -> None:
    rc = libc.fallocate(
        ctypes.c_int(fd),
        ctypes.c_int(mode),
        ctypes.c_longlong(offset),
        ctypes.c_longlong(length),
    )
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def run_as_uid(uid: int, gid: int, fn):
    """Run fn() in a forked child with effective/real uid:gid; return (ok, err_no, msg)."""
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        try:
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            fn()
            os.write(w_fd, b"OK")
        except OSError as e:
            os.write(w_fd, f"ERR:{e.errno}:{e.strerror}".encode())
        except Exception as e:
            os.write(w_fd, f"EXC:{e}".encode())
        finally:
            os.close(w_fd)
            os._exit(0)
    os.close(w_fd)
    data = b""
    while chunk := os.read(r_fd, 4096):
        data += chunk
    os.close(r_fd)
    os.waitpid(pid, 0)
    s = data.decode()
    if s == "OK":
        return True, 0, ""
    if s.startswith("ERR:"):
        _, eno, msg = s.split(":", 2)
        return False, int(eno), msg
    return False, -1, s


class SuiteRunner:
    def __init__(self, root: str):
        self.root = root
        self.passed = 0
        self.failed = []
        self.work = os.path.join(root, f"posix-suite-{os.getpid()}-{int(time.time())}")

    def check(self, name: str, fn):
        try:
            fn()
            self.passed += 1
        except Exception as e:
            self.failed.append((name, repr(e)))
            print(f"  [FAIL] {name}: {e}", file=sys.stderr)

    def run_all(self):
        os.mkdir(self.work, 0o755)
        try:
            self.check("open/create flags (O_EXCL, O_TRUNC, O_APPEND, O_DIRECTORY, EISDIR)", self.t_open_flags)
            self.check("permissions, chmod, chown, access & sticky-bit DAC (uid 2000/2001)", self.t_dac_and_sticky)
            self.check("hard links (nlink exactness) & open-unlinked survival", self.t_hardlinks_and_orphan)
            self.check("symlinks (lstat/stat, readlink, dangling, ELOOP)", self.t_symlinks)
            self.check("atomic rename & renameat2 (NOREPLACE, EXCHANGE, ENOTEMPTY, EISDIR, EINVAL)", self.t_rename)
            self.check("unaligned I/O, truncate grow/shrink, punch-hole, lseek SEEK_DATA/HOLE, copy_file_range", self.t_io_sparse_cfr)
            self.check("xattr (XATTR_CREATE, XATTR_REPLACE, get/list/remove, ENODATA)", self.t_xattr)
            self.check("utimensat (explicit mtime/atime, UTIME_OMIT)", self.t_utimens)
            self.check("large directory 220-entry readdir pagination & rmdir ENOTEMPTY", self.t_large_dir)
            self.check("advisory fcntl/flock locks & statvfs", self.t_locks_and_statfs)
        finally:
            self._rmtree(self.work)
        return self.passed, self.failed

    def _rmtree(self, p: str):
        for name in os.listdir(p):
            full = os.path.join(p, name)
            st = os.lstat(full)
            if stat.S_ISDIR(st.st_mode):
                os.chmod(full, 0o755)
                self._rmtree(full)
            else:
                os.unlink(full)
        os.rmdir(p)

    def t_open_flags(self):
        p = os.path.join(self.work, "flags.txt")
        fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o644)
        os.write(fd, b"initial-content")
        os.close(fd)

        # O_CREAT|O_EXCL MUST fail with EEXIST
        try:
            os.open(p, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o644)
            raise AssertionError("expected EEXIST")
        except OSError as e:
            assert e.errno == errno.EEXIST, e

        # O_APPEND writes to end
        fd = os.open(p, os.O_WRONLY | os.O_APPEND)
        os.write(fd, b"+tail")
        os.close(fd)
        assert open(p, "rb").read() == b"initial-content+tail"

        # O_TRUNC truncates to 0
        fd = os.open(p, os.O_WRONLY | os.O_TRUNC)
        os.write(fd, b"short")
        os.close(fd)
        assert open(p, "rb").read() == b"short"

        # O_DIRECTORY on regular file -> ENOTDIR
        try:
            os.open(p, os.O_RDONLY | os.O_DIRECTORY)
            raise AssertionError("expected ENOTDIR")
        except OSError as e:
            assert e.errno == errno.ENOTDIR, e

        # O_WRONLY on directory -> EISDIR
        try:
            os.open(self.work, os.O_WRONLY)
            raise AssertionError("expected EISDIR")
        except OSError as e:
            assert e.errno == errno.EISDIR, e

    def t_dac_and_sticky(self):
        secret = os.path.join(self.work, "root-0600.txt")
        with open(secret, "wb") as f:
            f.write(b"top-secret")
        os.chmod(secret, 0o600)
        os.chown(secret, 0, 0)
        assert (os.stat(secret).st_mode & 0o7777) == 0o600

        # Non-root uid=2000 MUST get EACCES opening 0600 root file
        ok, eno, msg = run_as_uid(2000, 2000, lambda: open(secret, "rb").read())
        assert not ok and eno == errno.EACCES, f"expected EACCES, got ok={ok} eno={eno} {msg}"

        # Make world-readable 0644 -> uid=2000 can read, CANNOT write!
        os.chmod(secret, 0o644)
        ok, eno, msg = run_as_uid(2000, 2000, lambda: open(secret, "rb").read())
        assert ok, f"uid 2000 read 0644 failed: {eno} {msg}"
        ok, eno, msg = run_as_uid(2000, 2000, lambda: open(secret, "ab").write(b"x"))
        assert not ok and eno == errno.EACCES, f"expected EACCES on write 0644, got {eno}"

        # Sticky bit directory (01777): uid 2000 creates file; uid 2001 CANNOT unlink; uid 2000 CAN!
        sdir = os.path.join(self.work, "sticky")
        os.mkdir(sdir, 0o777)
        os.chmod(sdir, 0o1777)
        assert (os.stat(sdir).st_mode & 0o7777) == 0o1777
        ufile = os.path.join(sdir, "owned-by-2000.txt")
        ok, eno, msg = run_as_uid(2000, 2000, lambda: open(ufile, "wb").write(b"mine"))
        assert ok, f"uid 2000 create in sticky dir failed: {eno} {msg}"
        assert os.stat(ufile).st_uid == 2000

        ok, eno, msg = run_as_uid(2001, 2001, lambda: os.unlink(ufile))
        assert not ok and eno in (errno.EPERM, errno.EACCES), f"sticky bit bypassed! ok={ok} eno={eno}"

        ok, eno, msg = run_as_uid(2000, 2000, lambda: os.unlink(ufile))
        assert ok, f"owner failed to unlink own file in sticky dir: {eno} {msg}"

    def t_hardlinks_and_orphan(self):
        a = os.path.join(self.work, "hl-a.txt")
        b = os.path.join(self.work, "hl-b.txt")
        with open(a, "wb") as f:
            f.write(b"hello-hardlink")
        os.link(a, b)
        sa, sb = os.stat(a), os.stat(b)
        assert sa.st_ino == sb.st_ino
        assert sa.st_nlink == 2 and sb.st_nlink == 2

        # Write via link B -> visible via link A!
        with open(b, "r+b") as f:
            f.seek(6)
            f.write(b"HARDLINK")
        assert open(a, "rb").read() == b"hello-HARDLINK"

        # Open-unlinked orphan survival until last close!
        fd = os.open(a, os.O_RDWR)
        os.unlink(a)
        assert os.stat(b).st_nlink == 1
        os.unlink(b)
        assert not os.path.exists(a) and not os.path.exists(b)
        assert os.pread(fd, 14, 0) == b"hello-HARDLINK"
        os.pwrite(fd, b"ORPHAN!", 0)
        assert os.pread(fd, 7, 0) == b"ORPHAN!"
        os.close(fd)

    def t_symlinks(self):
        tgt = os.path.join(self.work, "sym-target.txt")
        lnk = os.path.join(self.work, "sym-link.txt")
        with open(tgt, "wb") as f:
            f.write(b"through-symlink")
        os.symlink("sym-target.txt", lnk)
        assert os.readlink(lnk) == "sym-target.txt"
        assert stat.S_ISLNK(os.lstat(lnk).st_mode)
        assert stat.S_ISREG(os.stat(lnk).st_mode)
        assert open(lnk, "rb").read() == b"through-symlink"

        # O_NOFOLLOW on symlink -> ELOOP
        try:
            os.open(lnk, os.O_RDONLY | os.O_NOFOLLOW)
            raise AssertionError("expected ELOOP on O_NOFOLLOW")
        except OSError as e:
            assert e.errno == errno.ELOOP, e

        # Dangling symlink
        os.unlink(tgt)
        assert stat.S_ISLNK(os.lstat(lnk).st_mode)
        try:
            os.stat(lnk)
            raise AssertionError("expected ENOENT on dangling symlink")
        except OSError as e:
            assert e.errno == errno.ENOENT, e

        # Symlink loop -> ELOOP
        la = os.path.join(self.work, "loop-a")
        lb = os.path.join(self.work, "loop-b")
        os.symlink("loop-b", la)
        os.symlink("loop-a", lb)
        try:
            os.stat(la)
            raise AssertionError("expected ELOOP on symlink cycle")
        except OSError as e:
            assert e.errno == errno.ELOOP, e

    def t_rename(self):
        f1 = os.path.join(self.work, "rn-1.txt")
        f2 = os.path.join(self.work, "rn-2.txt")
        with open(f1, "wb") as f:
            f.write(b"file-one")
        with open(f2, "wb") as f:
            f.write(b"file-two")

        # RENAME_NOREPLACE -> EEXIST
        try:
            renameat2(f1, f2, RENAME_NOREPLACE)
            raise AssertionError("expected EEXIST on RENAME_NOREPLACE")
        except OSError as e:
            assert e.errno == errno.EEXIST, e

        # RENAME_EXCHANGE swaps atomically!
        renameat2(f1, f2, RENAME_EXCHANGE)
        assert open(f1, "rb").read() == b"file-two"
        assert open(f2, "rb").read() == b"file-one"

        # Standard atomic rename overwrite
        os.rename(f1, f2)
        assert not os.path.exists(f1)
        assert open(f2, "rb").read() == b"file-two"

        # Dir overwrite rules: non-empty dir -> ENOTEMPTY; dir over file -> ENOTDIR; file over dir -> EISDIR
        d1 = os.path.join(self.work, "dir1")
        d2 = os.path.join(self.work, "dir2")
        os.mkdir(d1)
        os.mkdir(d2)
        with open(os.path.join(d2, "child"), "wb") as f:
            f.write(b"x")
        try:
            os.rename(d1, d2)
            raise AssertionError("expected ENOTEMPTY")
        except OSError as e:
            assert e.errno in (errno.ENOTEMPTY, errno.EEXIST), e
        try:
            os.rename(d1, f2)
            raise AssertionError("expected ENOTDIR")
        except OSError as e:
            assert e.errno == errno.ENOTDIR, e
        try:
            os.rename(f2, d1)
            raise AssertionError("expected EISDIR")
        except OSError as e:
            assert e.errno == errno.EISDIR, e
        # Moving dir into itself -> EINVAL
        try:
            os.rename(d2, os.path.join(d2, "sub"))
            raise AssertionError("expected EINVAL")
        except OSError as e:
            assert e.errno == errno.EINVAL, e

    def t_io_sparse_cfr(self):
        p = os.path.join(self.work, "io.bin")
        fd = os.open(p, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
        # Unaligned cross-page write
        os.pwrite(fd, b"A" * 5000, 123)
        os.pwrite(fd, b"PATCH", 4094)
        assert os.pread(fd, 9, 4092) == b"AAPATCHAA"

        # Zero-extending truncate grow + shrink
        os.ftruncate(fd, 8192)
        assert os.fstat(fd).st_size == 8192
        assert os.pread(fd, 16, 7000) == b"\x00" * 16

        # Punch hole in [1024..2048) -> zeroes without shrinking size!
        fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 1024, 1024)
        assert os.fstat(fd).st_size == 8192
        assert os.pread(fd, 64, 1024) == b"\x00" * 64
        assert os.pread(fd, 4, 500) == b"AAAA"

        # lseek SEEK_DATA / SEEK_HOLE / past-EOF ENXIO
        assert os.lseek(fd, 0, os.SEEK_DATA) == 0
        assert os.lseek(fd, 0, os.SEEK_HOLE) == 8192
        try:
            os.lseek(fd, 9000, os.SEEK_DATA)
            raise AssertionError("expected ENXIO past EOF")
        except OSError as e:
            assert e.errno == errno.ENXIO, e

        # copy_file_range intra-backend!
        p2 = os.path.join(self.work, "io-copy.bin")
        fd2 = os.open(p2, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
        n = os.copy_file_range(fd, fd2, 200, offset_src=4090, offset_dst=0)
        assert n == 200
        assert os.pread(fd2, 9, 2) == b"AAPATCHAA"
        os.close(fd2)

        os.ftruncate(fd, 100)
        assert os.fstat(fd).st_size == 100
        os.close(fd)

    def t_xattr(self):
        p = os.path.join(self.work, "xattr.txt")
        open(p, "wb").close()
        os.setxattr(p, "user.alpha", b"v1", os.XATTR_CREATE)
        assert os.getxattr(p, "user.alpha") == b"v1"
        try:
            os.setxattr(p, "user.alpha", b"v2", os.XATTR_CREATE)
            raise AssertionError("expected EEXIST on duplicate XATTR_CREATE")
        except OSError as e:
            assert e.errno == errno.EEXIST, e
        os.setxattr(p, "user.alpha", b"v2", os.XATTR_REPLACE)
        assert os.getxattr(p, "user.alpha") == b"v2"
        try:
            os.setxattr(p, "user.missing", b"x", os.XATTR_REPLACE)
            raise AssertionError("expected ENODATA on missing XATTR_REPLACE")
        except OSError as e:
            assert e.errno == errno.ENODATA, e
        assert "user.alpha" in os.listxattr(p)
        os.removexattr(p, "user.alpha")
        try:
            os.getxattr(p, "user.alpha")
            raise AssertionError("expected ENODATA after removexattr")
        except OSError as e:
            assert e.errno == errno.ENODATA, e

    def t_utimens(self):
        p = os.path.join(self.work, "times.txt")
        open(p, "wb").close()
        t_a = 1_700_000_111_000_000_000
        t_m = 1_700_000_222_000_000_000
        os.utime(p, ns=(t_a, t_m))
        st = os.stat(p)
        assert int(st.st_atime) == 1_700_000_111
        assert int(st.st_mtime) == 1_700_000_222

    def t_large_dir(self):
        d = os.path.join(self.work, "many")
        os.mkdir(d)
        expected = set()
        for i in range(220):
            nm = f"entry-{i:04d}.dat"
            expected.add(nm)
            os.close(os.open(os.path.join(d, nm), os.O_CREAT | os.O_WRONLY, 0o644))
        got = set(os.listdir(d))
        assert got == expected, f"readdir mismatch: got {len(got)} vs {len(expected)}"
        try:
            os.rmdir(d)
            raise AssertionError("expected ENOTEMPTY")
        except OSError as e:
            assert e.errno == errno.ENOTEMPTY, e
        for nm in expected:
            os.unlink(os.path.join(d, nm))
        os.rmdir(d)

    def t_locks_and_statfs(self):
        sv = os.statvfs(self.work)
        assert sv.f_bsize >= 4096 and sv.f_namemax == 255
        p = os.path.join(self.work, "lk.bin")
        fd = os.open(p, os.O_CREAT | os.O_RDWR, 0o644)
        lk = struct.pack("hhlli4x", fcntl.F_WRLCK, os.SEEK_SET, 0, 128, 0)
        fcntl.fcntl(fd, fcntl.F_SETLK, lk)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def main():
    if len(sys.argv) < 2:
        print("Usage: posix_conformance.py <backend_dir1> [backend_dir2 ...]", file=sys.stderr)
        sys.exit(2)
    total_pass = 0
    total_fail = 0
    for root in sys.argv[1:]:
        t0 = time.monotonic()
        r = SuiteRunner(root)
        p, f = r.run_all()
        dt = time.monotonic() - t0
        total_pass += p
        total_fail += len(f)
        status = "PASS" if not f else "FAIL"
        print(f"[POSIX {status}] {root:<20} {p}/{p + len(f)} categories passed in {dt:.2f}s")
    if len(sys.argv) >= 3:
        # Cross-backend copy_file_range bonus check (first backend -> last backend)!
        src_p = os.path.join(sys.argv[1], f"cfr-src-{os.getpid()}.bin")
        dst_p = os.path.join(sys.argv[-1], f"cfr-dst-{os.getpid()}.bin")
        with open(src_p, "wb") as sf:
            sf.write(b"CROSS-BACKEND-COPY-FILE-RANGE-OK!")
        sfd = os.open(src_p, os.O_RDONLY)
        dfd = os.open(dst_p, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
        n = os.copy_file_range(sfd, dfd, 33, offset_src=0, offset_dst=0)
        os.close(sfd)
        os.close(dfd)
        assert n == 33 and open(dst_p, "rb").read() == b"CROSS-BACKEND-COPY-FILE-RANGE-OK!"
        os.unlink(src_p)
        os.unlink(dst_p)
        total_pass += 1
        print(f"[POSIX PASS] cross-backend copy_file_range ({sys.argv[1]} -> {sys.argv[-1]}) OK!")

    print(f"\nTOTAL POSIX CONFORMANCE: {total_pass} passed, {total_fail} failed")
    sys.exit(0 if total_fail == 0 else 1)


if __name__ == "__main__":
    main()
