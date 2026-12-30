# Evidence — Rung 1: Core Foundation, `std.Io` Fiber Executor, Model Checker, & R5 Memory/Cache Core

- **Date:** 2026-12-30
- **Binary:** `dgfs 0.1.0` (`gate` profile: `ReleaseSafe` + thin LTO, Zig 0.17.1)
- **Venue:** Linux `7.4.0-rc5-1-mainline-sqz-rc` x86_64

## What landed

1. **Build & CLI (`build.zig`, `build.zig.zon`, `src/main.zig`):** Single `dgfs` binary with `gate` (`ReleaseSafe` + thin LTO) and `dist` (`ReleaseSafe` + fat LTO + split `dgfs.debug`) profiles, startup `GFS_*` knob refusal gate, `zig build gate` (`fmt` + `test` + `rails`).
2. **Core foundation (`src/core/`):** Pinned SMHasher3-verified `sqzhash128` + `checksum` facade (`DGFS    FORMAT01` format key, zero-extended `keyFromSeed`), hot-path `clock` (calibrated TSC/CNTVCT `phaseNs`, coarse cmtime), `derive` (`Facts`, power-of-2/alignment/percentage helpers + fuzz target), `counters` (`ShardedCounter`, `Gauge`, exact-sum `ShardedLatencyHistogram`, must-stay-0 `Tripwire`, comptime JSON export), `errors` (4-class typed error union + total bidirectional Linux errno table), `knobs` (single `GFS_*` registry & total parser + fuzz target), `log` (expected-error test seam), `thread_name` (15-char budget + dgfs CPU classes including `gfs-tikv-io`, `gfs-be-io`, `gfs-wal`, `gfs-webui`), `fuzzkit` (`GFS_TEST_FUZZ_REPLAY`), `testkit` (`GFS_TEST_RELEASE_GATE`).
3. **Exhaustive Model Checker (`src/model/explorer.zig`):** State-graph DFS explorer with TSO store-buffer modeling, quiescence (`stuck()`), and cycle (`CycleViolated`) detection; every model verified alongside its proven weakening (`expectFails`):
   - `model/explorer`: Dekker SeqCst fence (weakening: dropped store-buffer drain).
   - `sync/rwlock_model`: 5 models (`ParkRacingRelease`, `DeadWaiter`, `MutualExclusion`, `WriterPreference`, `FastPathRacingWaiter`) — weakenings: split try/register, check-then-sleep, assign-on-release, split check/set, no write preference, check-before-waiters-bit.
   - `sync/notify_model`: permit + epoch enable-then-recheck — weakenings: late epoch read, recheck-before-enable, dropped permit store.
   - `sync/arc_swap_model`: split-count latch-free snapshots — weakenings: naive two-step load, split swap reconcile, non-CAS flush.
   - `sync/mpmc_pool_model`: bounded Vyukov ring wrap-around retry.
   - `exec/{task_state,futex_table,group,wake_core,slot_pool,fanout_slack}_model`: fiber lifecycle, futex Dekker, group join, coalescer wake, slot pool trim, and optional fan-out slack models.
4. **Sync, `io_uring` Park, & `std.Io` Fiber Executor (`src/sync/`, `src/io/ring_park.zig`, `src/exec/`):** Full `GfsIo` `std.Io` fiber executor over Linux `io_uring` (`ParkedRing` + `WakeCoalescer`), 2 s ticked park backstop, 7-level Charter §2 debug `lock_order` rail, and two-executor test verification (`Io.Threaded` + `GfsIo`).
5. **R5 Memory Budget & Unified Sharded LRU Cache (`src/mem/`):** Demand-paged `lazy` tables (`MADV_NOHUGEPAGE`), R5 `MemBudget` (cgroup v2 ancestor walk, Green/Yellow/Red hysteresis, fleet share, 1 Hz sampler + fuzz target), `sizing` (`GFS_READ_CACHE_PCT`, `GFS_WRITE_CACHE_PCT`, `GFS_TRANSPORT_MEM_*`, sheddable `webuiBufferCap`), and unified `Cache(Entry, Sink)` supporting both sync drop and async promote eviction.
6. **Static Rails (`tests/rails.zig`):** Forward + inverse `GFS_*` knob census (zero unregistered literals, zero dead knobs), fuzz entry census, skip ledger census, and zero `SQUEEZEFS_` residue.

## Verification

- `zig build gate -Drelease-gate=true --summary all`: **9/9 steps succeeded; 336/336 tests passed** (`331/331` unit/model/fuzz-mirror tests in `dgfs-unit`, `5/5` static rails in `dgfs-rails`, `0` skipped, `0` failed, `MaxRSS: 79M`).
- `GFS_MEM_BUDGET_MB=0 ./zig-out/bin/dgfs --version`: refuses loudly naming admissible range `1..=1048576` (`exit=1`).
