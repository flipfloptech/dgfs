# Rung 4 Evidence Note — Encrypted Cluster Wire, Slot Leases, GPFS Tokens & Distributed Locks

**Status:** Complete & Verified (Unit + Model Checks + Fuzz + Static Rails + Live 5-VM Incus Cluster)
**Date:** 2026-12-30
**Branch:** `dev`

## Delivered Components
1. **Mutual-Auth Forward-Secret Peer Wire (`src/wire/cluster.zig`):**
   - Pure-Zig stdlib crypto (zero OpenSSL/C/Rust FFI): Ed25519 mutual identity authentication (`verifyStrict` against TiKV `rbac.PolicyTable`), ephemeral X25519 ECDH forward secrecy, directional SHA-256 session keys, and ChaCha20-Poly1305 AEAD framing with strict monotonic 64-bit replay-proof nonces.
   - Canonical `extern struct` `HelloWire` (144 B) and `FrameHeaderWire` (24 B) with `comptime` assertions, `wire_auth_tamper` tripwire, loopback rogue-peer rejection test, and `fuzzkit.fuzz` total decoders.
2. **TiKV Member & Fenced Slot Leases (`src/coherence/lease.zig`, `lease_model.zig`):**
   - `MemberLeaseRecord` (`0x03`, `sqzhash128` + fuzz) heartbeated every `T_hb = 10 s`, expiring at `T_owner = 45 s`, with automatic expired-member sweeping.
   - `SlotLeaseRecord` (`0x04`) `claimOrLookupSlot` and `handoverSlot` enforcing strictly monotonic `generation + 1` fencing (`error.Fenced` on stale writer).
   - Exhaustive `model/explorer.zig` proof (`expectHolds`) paired with `drop_fence_check` weakening (`InvariantViolated`).
3. **GPFS-Strict Metadata & Data Tokens (`src/coherence/tokens.zig`, `tokens_model.zig`):**
   - `TokenAuthority` (`MS`/`MX`/`DR`/`DW` with disjoint byte-range parallel `DW` grants, mutex NEVER held across peer recall RPCs, `evictMember`) + `LocalTokenCache`.
   - Two exhaustive models: `GrantRecallModel` (`skip_recall` -> `InvariantViolated`) and `RecallNotifyDeadlockModel` (`sync_notify_before_ack` -> `StuckViolated`).
4. **Distributed `fcntl` & `flock` Lock Manager (`src/coherence/locks.zig`, `locks_model.zig`):**
   - Independent `.posix` byte-range (exact splitting/trimming, `F_GETLK`/`F_SETLK`/`F_SETLKW`) and `.flock` domains, wait-for graph `EDEADLK` deadlock detection, `FUSE_INTERRUPT` -> `EINTR` cancellation, zero-RPC fast path on `FUSE_FLUSH`/`FUSE_RELEASE`, failover Lock Grace Period (`startGracePeriod`/`reclaimLock`/`endGracePeriod`), and TiKV `0x08` `LockJournalRecord` codec + fuzz.
   - Exhaustive `locks_model.zig` proof of the `FUSE_SETLKW` grant vs `FUSE_INTERRUPT` race (`grant_without_checking_cancel` -> `FinalViolated`).
5. **Encrypted Peer Mesh + FUSE Integration (`src/coherence/peer.zig`, `src/fuse/session.zig`, `src/main.zig`):**
   - `CoherenceNode` routing per-inode tokens & locks via TiKV slot leases over pooled `PeerConn` connections (dedicated non-pooled connections for blocking `FUSE_SETLKW`, clean `SHUT_RDWR` shutdown).
   - `FuseSession` negotiates `FUSE_POSIX_LOCKS | FUSE_FLOCK_LOCKS`, offloads contended `FUSE_SETLKW` off the io_uring queue worker thread so same-CPU unlocks never stall, handles sideband `FUSE_INTERRUPT`, and runs a dedicated `gfs-fuse-ntf` async thread emitting `FUSE_NOTIFY_INVAL_INODE`.
   - `dgfs mount` adds `--peer-listen`, `--peer-advertise`, `--member-id`, and `--member-key` (`0600` Ed25519).

## Verification Evidence
- **Release Gate:** `zig build gate -Drelease-gate=true --summary all` → **9/9 steps; 430/430 tests passed** (`425/425 dgfs-unit`, `5/5 dgfs-rails`, 0 leaks, 0 skips, 0 failures).
- **Live 5-VM Incus Cluster (`scripts/incus-lab/verify.sh`):**
  - Mounted `dgfs-client` (`10.60.0.13:7400`, `/local` + `/nfs` + `/s3`) and `dgfs-client2` (`10.60.0.14:7400`, shared `/nfs` + `/s3` only) over stock Linux 7.4 FUSE-over-io_uring + real TiKV + real RustFS + real Linux NFSv4.
  - Verified cross-VM GPFS token recall + `FUSE_NOTIFY_INVAL_INODE` (client2 immediately observed client1 overwrite without stale page cache).
  - Verified cross-VM `fcntl` `F_GETLK` (saw remote `F_WRLCK` `[0..16)`), `F_SETLK` (`EAGAIN`), blocking `F_SETLKW` (waited `2.16s` and woke cleanly on remote close), and cross-VM BSD `flock` (`LOCK_NB` -> `EWOULDBLOCK`, blocking `LOCK_EX` acquired after remote unlock).
