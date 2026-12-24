# Running the MEV feed

`mev-runner` attaches to the validator's feed in shared memory and passes the
records to one module, a shared library. Validator-side own-leader transaction
injection is opt-in via `--mev-inject` (off by default, BAM-excluded; advertised
to `mev-runner` via `Welcome.capabilities` in protocol `1.5` and to modules via
`MevHost.capabilities` `MEV_HOST_CAP_INJECT` in ABI `1.1`, with `MevHost.inject`
returning `MEV_UNAVAILABLE` without touching shared memory when off), and early
deshredded wire transactions are opt-in per subscription (`SUB_WANT_DESHRED` /
`SUB_DESHRED_ALL`). Metrics and log lines are in [METRICS.md](METRICS.md). Module authors should read the
normative C ABI ([module-abi.md](module-abi.md)), wire format
([feed-format.md](feed-format.md)), and standalone C example
([examples/minimal_module.c](examples/minimal_module.c)); version and deployment
checks are in the compatibility checklist,
[UPSTREAM_MERGE_CHECKLIST.md](UPSTREAM_MERGE_CHECKLIST.md).

**Load only a module you trust.** It sees the whole feed, including
transactions executed as leader before the block is public, and can reach
whatever the runner's user can.

## Quick path

On 64-bit little-endian Linux with glibc, with the build packages from the
[README](../../README.md) and, by default, at least 1 GiB for the feed, build
from a reviewed commit:

```bash
./cargo build --release --locked -p agave-validator -p mev-runner -p mev-placeholder-module
sha256sum target/release/libmev_placeholder_module.so
```

Record the digest. In each shell below, as the validator's user, set `LEDGER`
to the ledger directory, `MODULE_SHA256` to the recorded digest, and:

```bash
MEV_DIR="$HOME/mev"
install -d -m 0700 "$MEV_DIR"
```

Start the validator with its existing arguments, without `--bam-url`:

```bash
VALIDATOR_ARGS=(--ledger "$LEDGER" --identity /path/to/identity.json) # and all your others
target/release/agave-validator "${VALIDATOR_ARGS[@]}" --mev-socket "$MEV_DIR/validator.sock"
```

Once it logs `mev: accepting runners`, after startup replay, start the runner.
This subscribes to the Clock sysvar:

```bash
target/release/mev-runner --socket "$MEV_DIR/validator.sock" \
    --module target/release/libmev_placeholder_module.so \
    --module-sha256 "${MODULE_SHA256:?set it to the reviewed digest}" \
    --set accounts=06a7d51718c774c928566398691d5eb68b5eb8a39b4b6d5c73555b2100000000 &
RUNNER_PID=$!
```

[Check the status](#status-and-detach). To stop, send the runner SIGTERM. The
validator's exit command waits for a restart window; a service manager may
start the validator again:

```bash
kill -TERM "$RUNNER_PID"; wait "$RUNNER_PID"
target/release/agave-validator --ledger "$LEDGER" exit
```

## Users and socket

- The runner refuses root. It may share the validator's non-root user, as
  above, but warns if the socket peer's actual uid is its own: the module can
  then reach the validator's files. **In production use a separate user.**
- It sets `PR_SET_NO_NEW_PRIVS` before it loads the module, and exits with 64
  if that fails.
- The socket directory must belong to the validator's user, not be writable by
  group or other, and not be a symbolic link. The validator accepts only the
  uid in `--mev-runner-uid`. If that is not its own, the socket has mode 0666
  and the directory limits who can reach it.

## Validator options

| Option | Default | Meaning |
| --- | --- | --- |
| `--mev-socket PATH` | off | turns the feed on; the others need it |
| `--mev-runner-uid UID` | the validator's uid | the only uid accepted |
| `--mev-feed-rings COUNT` | from the thread counts, 64 to 1024, lowered to fit 16 GiB | total rings, 4 to 1024 |
| `--mev-feed-ring-bytes BYTES` | 16777216 | size of each ring, a power of two |
| `--mev-max-account-bytes BYTES` | 65536 | data copied per account, 0 to 1048576 |
| `--mev-max-record-bytes BYTES` | 262144 | largest record, 160 to 4194304 |
| `--mev-max-commit-call-bytes BYTES` | 1048576 | transaction record bytes per commit call, 0 to 4194304; summaries are always sent |
| `--mev-status-cpu CPU` | not pinned | CPU of the status thread, within the validator's affinity |
| `--mev-status-spin` | off | the status thread spins while attached, using a whole CPU |
| `--mev-max-unreleased-sessions COUNT` | 2 | memory release failures that stop admission; at least 1 |
| `--mev-track-leader-tx-index` | off | block positions for leader transactions; adds a lock per recorded batch |
| `--mev-disable-feed-numa-policy` | policy on | turns off the [feed memory policy](METRICS.md#feed-memory-policy) |
| `--mev-inject` | off | enables validator own-leader transaction injection (`WELCOME_CAP_INJECT` / `MEV_HOST_CAP_INJECT`); requires `--mev-socket` and excludes `--bam-url` |
| `--mev-max-injects-per-slot COUNT` | 64 | per-slot inject request limit (also derives `1x` txs, `2x` signatures, and `4 KiB/req` decoded bytes; survives runner re-attach and charges rejected requests) |
| `--mev-gate-wait-us US` | 0 (off) | bounded post-commit market-gate hard wait in microseconds (clamped `<= 10000`); requires `--mev-inject` and excludes `--bam-url` |
| `--mev-gate-decision-wait-us US` | 0 (`wait_us`) | initial decision wait before requiring `PendingBuild` or arriving `InjectRequest` (clamped `<= wait_us`); requires `--mev-inject` and excludes `--bam-url` |
| `--mev-gate-batch-split` | off | defer later transactions in the same banking batch sharing writable gated accounts with an admitted trigger; requires `--mev-inject` and excludes `--bam-url` |
| `--mev-gate-slot-budget-us US` | 25000 | per-slot cumulative market-gate wait cap in microseconds (clamped `<= 50000`); requires `--mev-inject` and excludes `--bam-url` |
| `--mev-gate-min-slot-remaining-ms MS` | 50 | minimum remaining slot time in ms below which the gate bypasses immediately (clamped `>= 20`); requires `--mev-inject` and excludes `--bam-url` |
| `--mev-gate-dry-run` | off | record trigger/split/gate telemetry without deferring transactions or waiting; requires `--mev-inject` and excludes `--bam-url` |

### Memory of the rings

The feed's shared region takes the number of rings times the size of a ring once
all rings are in use: `--mev-feed-rings` times `--mev-feed-ring-bytes`. The size
is the same for every ring. 256 rings of 16 MiB are 4 GiB, and of 64 MiB 16 GiB.
Larger records fill a ring sooner, so with higher `--mev-max-*` limits a larger
ring can be needed.

The runner accepts a region of up to `--max-region-bytes`, 16 GiB by default.
What happens if the region would be larger:

- Without `--mev-feed-rings` the validator takes fewer rings, so that the region
  fits 16 GiB, and logs a warning with both numbers. It does not know a limit
  that was raised at the runner. A thread that publishes and gets no ring loses
  its records (`dropped_no_ring`). If not even 64 rings fit, the validator does
  not start.
- With `--mev-feed-rings` the validator uses that number as it is. The runner
  then refuses the region and exits with 3, unless its `--max-region-bytes` is
  raised.

The region also holds the ring of the replies and some administration, so 256
rings of 64 MiB are already too many for 16 GiB, and 255 fit.

### Sizing account, record, and commit-call limits

Keep `--mev-max-record-bytes` **strictly higher** than `--mev-max-account-bytes`.
A single `TX_COMMIT` record carries its 16-byte ring header, 144-byte fixed
header, optional `TxBody`, and every `AccountWrite` entry (88 bytes plus copied
data each) inside `--mev-max-record-bytes`. If `--mev-max-account-bytes` equals
`--mev-max-record-bytes`, one large account write consumes the entire record
budget and starves small trailing account writes in the same `TX_COMMIT`
(truncating their data or setting `TX_WRITES_TRUNCATED`).

- The defaults reflect this headroom: 64 KiB (`65536`) per account inside a
  256 KiB (`262144`) record and a 1 MiB (`1048576`) per-commit-call budget.
- `--mev-max-account-bytes` is capped at 1 MiB (`1048576`), while both
  `--mev-max-record-bytes` and `--mev-max-commit-call-bytes` are capped at
  4 MiB (`4194304`). Because each ring's effective record limit is also bounded
  by a quarter of `--mev-feed-ring-bytes`, a 2 MiB record limit requires at
  least an 8 MiB feed ring and a 4 MiB record limit requires at least the
  default 16 MiB feed ring.
- When setting `--mev-max-account-bytes` up to 1 MiB (for example with
  `FULL_WRITE_SET`), set `--mev-max-record-bytes` strictly higher (for example
  2–4 MiB, `2097152`–`4194304`) and raise `--mev-max-commit-call-bytes` up to
  4 MiB (`4194304`) as needed, so multi-account `TX_COMMIT` records carrying a
  large account do not truncate trailing smaller accounts.
- **CPU / L3 cache placement for large feeds**: when raising feed limits toward
  1–4 MiB with `FULL_WRITE_SET`, pin the runner's feed thread (`--cpu` inside
  `AllowedCPUs=`, on dedicated CPUs not used by the validator) in the **same L3
  cache domain (CCX)** as the validator's publishing threads where topology
  permits. That avoids cross-CCX and cross-socket cache-line transfers on large
  records without competing with validator threads for the same core.

### Own-leader transaction injection (`--mev-inject`)

Transaction injection is **off by default**. Pass `--mev-inject` alongside
`--mev-socket` to enable the validator's `mevInject` consumer:

- **Mutual exclusion with BAM**: startup refuses `--mev-inject` together with
  any non-empty `--bam-url` (even without `--mev-socket`), `setBamUrl` with a
  URL is refused while MEV is configured, and `mevInject` rejects requests with
  `6 BAM_ACTIVE` if BAM is active.
- **No module keys on the validator**: the validator holds no module keypairs
  and never signs transactions; every injected wire transaction must arrive
  pre-signed and pass ed25519 signature verification (`10 SIG_VERIFY`).
- **Per-slot budgets (`--mev-max-injects-per-slot`)**: defaults to `64`
  requests per slot, which also derives per-slot caps of `64` transactions,
  `128` signatures, and `256 KiB` decoded wire bytes. Budgets live on the
  validator's `mevInject` thread, **survive runner disconnect/re-attach**, and
  **charge rejected requests** (including malformed or duplicate ones). Strictly
  more than `64` rejects with codes `1` (`BAD_ENCODING`), `2`
  (`STALE_GENERATION`), or `10` (`SIG_VERIFY`) within 1 second detach the
  session (`DetachReason::ProtocolFault`).
- **No PoH handover rescheduling**: injected transactions execute through a
  dedicated no-handover `Consumer` path sharing the validator's
  `BundleAccountLocker`; they either record on the target leader bank (emitting
  `TX_COMMIT` with `Origin::MevInject = 3`) or fail cleanly in `INJECT_RESULT`
  without ever being rescheduled across a PoH slot handover.
- **When `--mev-inject` is off**: `mevInject` stays parked without touching
  banking or leader state and cleanly rejects valid-framing inject requests with
  `3 UNSUPPORTED`. `mevStatus` reports `injectEnabled`, `injectReceived`,
  `injectExecuted`, `injectRejected`, `injectRetries`, `injectProtocolFaults`,
  and `injectBadRequestDetaches`.

### Bounded market gate and intrabatch split (`--mev-gate-*` / `set-mev-gate`)

All `--mev-gate-*` startup flags default **off** (`--mev-gate-wait-us 0`,
`--mev-gate-batch-split` off), adding a single relaxed atomic load and zero
locks, allocations, or waits to `Consumer` when disabled or when no module is
attached.

- **Startup & BAM guardrails**: every `--mev-gate-*` flag requires
  `--mev-inject` (and `--mev-socket`) and excludes `--bam-url`. Hard safety
  clamps (`wait_us <= 10000`, `decision_wait_us <= wait_us`,
  `slot_budget_us <= 50000`, `min_slot_remaining_ms >= 20`) are enforced
  identically at CLI startup and on runtime `setMevGate`.
- **Strategy-agnostic matching**: trigger transactions are matched strictly
  against the currently attached module's subscribed `owner_programs` set
  (borrowed lock-free from `mev-host`), excluding standard Solana runtime and
  SPL core utility programs (such as System, Compute Budget, Vote, Stake,
  Config, Address Lookup Table, Sysvar, BPF/v4 loaders, SPL Token, Token-2022,
  Associated Token Account, and SPL Memo). Those utility programs remain
  subscribable in the feed for account-state updates and still allow
  transactions that also reference another subscribed program to trigger, but
  they do not trigger `MevGate` by themselves. Vote transactions are never
  matched, split, or deferred.
- **Runtime control without restart (`agave-validator set-mev-gate` / `get-mev-gate`)**:
  Whenever `--mev-inject` was passed at startup, `WELCOME_CAP_GATE` is
  advertised on protocol `1.6` sessions even if `--mev-gate-wait-us` starts at
  `0`. Operators can inspect and toggle the gate live via admin RPC:

```bash
# Inspect live config and attachment/capability status
agave-validator -l "$LEDGER" get-mev-gate

# Observe in dry-run mode without deferring or waiting
agave-validator -l "$LEDGER" set-mev-gate \
  --wait-us 3000 --decision-wait-us 800 --batch-split true --dry-run true

# Arm live bounded market gate + intrabatch split
agave-validator -l "$LEDGER" set-mev-gate --dry-run false

# Disarm immediately (wakes and clears any active waiters)
agave-validator -l "$LEDGER" set-mev-gate --disable
```

  `setMevGate` refuses enablement (`waitUs > 0` or `batchSplit: true`) if
  `--mev-inject` was not passed at startup or if a BAM URL is configured/active.

### Early deshredded wire transactions (`SUB_WANT_DESHRED` / `SUB_DESHRED_ALL`)

Modules can opt into pre-replay wire transactions reconstructed from completed
shred data sets (`solComplDataSet`):

- **Zero overhead when unsubscribed**: when no session subscribes with
  `SUB_WANT_DESHRED` (and neither RPC nor Geyser needs completed data sets),
  `CompletedDataSetsService` skips blockstore entry reads and deserialization.
- **Dedicated ring isolation (protocol `1.4`)**: the validator reserves one
  dedicated SPSC ring (`Welcome.deshred_ring_id`) exclusively for
  `KIND_DESHRED_WIRE_TX` records and never hands it to commit threads. Overruns
  or gaps on that ring emit `LOSS` tagged with `LOSS_FLAG_DESHRED`
  (`LossScope::Deshred`), which never invalidates committed account baselines or
  the bank tree.
- **Filter flags**: `SUB_WANT_DESHRED` (`want_deshred=1`) delivers non-vote
  deshredded transactions whose static account keys or V0 ALT table keys match
  the subscription filter; adding `SUB_DESHRED_ALL` (`deshred_all=1`, valid only
  when `want_deshred=1` is also set) delivers **all** non-vote deshredded
  transactions regardless of the key filter so modules can resolve V0 ALT
  indices from their own account mirror without bank locks on the validator.
- **Bounds**: simple votes are skipped, catch-up slots more than `4` slots
  behind `max_slots.shred_insert` are skipped, and records exceeding
  `--mev-max-record-bytes` are skipped without truncation (`deshred_oversize`).

## Runner options

| Option | Default | Meaning |
| --- | --- | --- |
| `--socket PATH` | required | the validator's `--mev-socket` |
| `--module PATH` | required | the module |
| `--module-sha256 HEX` | not checked | loads the module only if its file has this SHA-256 |
| `--set KEY=VALUE` | none | module configuration, repeatable |
| `--cpu N` | not pinned | CPU of the feed thread, allowed to the process |
| `--idle spin` or `--idle park:US[,after:US]` | `park:100,after:50` | when idle, spin (uses a whole CPU), or poll for `after` µs and then sleep up to `park` µs at once: [see below](#how-the-runner-waits) |
| `--stats-secs N` | 10 | period of the stats line; 0 leaves the final one |
| `--max-feed-rings N` | 1024 | most rings accepted |
| `--max-region-bytes N` | 17179869184 | largest shared region accepted |

The example module's `--set` keys are `owners` and `accounts` (comma-separated
64-digit hexadecimal keys, not base58; none by default), `full_write_set`,
`want_deshred`, and `deshred_all` (0 or 1, default 0; `deshred_all=1` requires
`want_deshred=1`), `max_account_bytes` (can only lower the
validator's limit), `stats_secs` (default 10) and the `cache` keys of the
[pool cache file](#pool-cache-file). Others are for tests.

### How the runner waits

With `--idle park:US` the runner keeps polling after it delivers a record and
parks (sleeps until it is woken, or for US µs at most) only when it delivered
nothing for the `after` time. That is 50 µs unless `,after:US` is given.

- **Parks.** If records arrive at random, the runner goes to sleep after a
  record fewer than about 7,400 times per second, at any rate, and hardly ever
  at high rates. Records evenly spaced just over 50 µs apart are the worst case,
  with up to about 20,000. The record that ends such a sleep costs the validator
  a wake, sometimes more than one: each is a system call on one of its threads.
  The first wake reaches a sleeping runner, so the limit on useless wakes does
  not count it; further ones for the same sleep can count. A park that ends
  after US µs without a record is repeated at no cost to the validator, and
  `parks=` in the stats line counts it too.
- **Processor time.** The polling takes at most 50 µs of processor time per gap
  between records (or the `after` time you set), plus the sweep under way. With
  records less than 50 µs apart the runner therefore uses nearly a whole CPU.
- **`after:0`** parks as soon as the rings are empty. At high rates that is
  after nearly every record, and the validator can detach the runner for it:
  [`wake_limits`](#what-to-do-about-a-budget-detach).

#### A validator that leads: `park:100,after:200`

The default is `park:100,after:50`. For a validator that produces blocks we
recommend `--idle park:100,after:200`.

- **Why.** On a leader, transactions can reach the feed one per commit call:
  on banking workers that have no backlog, and on the Jito bundle thread,
  where a call holds at most 5. With `after:50` the runner then goes to sleep
  between two records, and the validator pays a wake for nearly each one.
- **What was measured**, on an AMD EPYC server, with one transaction per call
  in leader turns of 1.72 s every 5 s, which is eight slots at 214.5 ms, the
  mean slot time measured on mainnet for this test; with longer slots the
  same turn covers fewer of them. The tap share is the part of a validator
  thread's time that goes to the feed; the runner is detached at 2%.

  | Matching transactions | `after:50` | `after:200` |
  |---|---|---|
  | 6,700 per second | about 1.0% | about 0.5% |
  | 13,400 per second | 1.6 to 2.0%, detached in 2 of 9 runs | 0.9 to 1.0% |

- **The price.** During a leader turn the runner uses about a whole core
  (94 to 97% of the turn, against 39% and 59 to 76% with `after:50`). Outside
  turns, on replay, it depends on how the records arrive: 8% of a core with
  either setting when they come in bursts, and 43% against 14% when they come
  evenly at 2,000 per second.
- **Where it does not help.** The setting only helps when records are less
  than 200 µs apart. A node that never leads gains nothing from it.

## Run it as a service

The [reference unit](mev-runner.service) needs systemd 247 or later and cgroup
v2. Here the validator runs as `solana`:

```bash
sudo groupadd --system mevfeed
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin mev-runner
echo 'd /run/mev 0750 solana mevfeed -' | sudo tee /etc/tmpfiles.d/mev.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/mev.conf
sudo install -d -o root -g root -m 0755 /opt/mev/bin /opt/mev/lib /etc/mev-runner
sudo install -o root -g root -m 0755 target/release/mev-runner /opt/mev/bin/mev-runner
```

Restart the validator with these arguments added, where 987 stands for the
output of `id -u mev-runner`:

```text
--mev-socket /run/mev/validator.sock --mev-runner-uid 987
```

[Install the module](#install-or-replace-a-module), then create
`/etc/mev-runner/mev-runner.env`, writable by root only. An empty digest is
refused (exit 64).

```text
MEV_SOCKET=/run/mev/validator.sock
MEV_MODULE=/opt/mev/lib/module.so
# The digest recorded at the review.
MEV_MODULE_SHA256=
# --cpu must be within AllowedCPUs= of the unit (2-3 as shipped).
MEV_RUNNER_ARGS=--cpu 3 --set accounts=06a7d51718c774c928566398691d5eb68b5eb8a39b4b6d5c73555b2100000000
```

Install the unit and edit every `TAILOR` line: validator unit, CPUs, memory
limit, and the real paths of the ledger and every key directory, which are
hidden from the runner.

```bash
sudo install -o root -g root -m 0644 docs/mev/mev-runner.service /etc/systemd/system/mev-runner.service
sudoedit /etc/systemd/system/mev-runner.service
systemd-analyze verify /etc/systemd/system/mev-runner.service
sudo systemctl daemon-reload
sudo systemctl enable --now mev-runner
```

It retries every 5 s while the validator is down or replaying. Stop it with
`sudo systemctl stop mev-runner`. It hides `/home`, `/root` and `/tmp`, so keep
the socket and module elsewhere. A second runner replaces the first.

### Memory on a host with several NUMA nodes

With `kernel.numa_balancing` on and more than one node, the kernel regularly
marks a process's memory, to learn which node uses it, and moves pages. It does
this from inside the process's own threads, so it can stop the feed thread for
milliseconds. `NUMAPolicy=local` in the unit prevents that: the kernel leaves
private memory alone if the process has a memory policy, here "allocate on the
node that asks". The feed's shared memory has the
[validator's policy](METRICS.md#feed-memory-policy) and is not affected. The
runner itself never sets a policy: its memory is yours and the module's.

- **To remove it**, delete the line and run `sudo systemctl daemon-reload` and
  `sudo systemctl restart mev-runner`. Do that if the runner may move between
  nodes: with the policy, its memory stays where it was first used. With one
  node, or with balancing off, the line gains nothing.
- **A runner started by hand** needs `numactl --membind=all` before its command,
  or `numactl --localalloc` with numactl 2.0.15 or later. **Up to 2.0.14, which
  Ubuntu 22.04 has, `--localalloc` sets the default policy and so changes
  nothing.**
- **To check**, run `sudo grep -E ' (heap|stack)' /proc/<pid>/numa_maps` with the
  runner's process id: the second column is `local` or `bind:...`, not `default`.

What was measured, on one host with two nodes: without a policy the thread that
reads the feed had 15 stops longer than 1 ms in one benchmark run and 17 in
another; with it, none in one run. The second run was traced: nearly all of its
time went to a recording file that only the benchmark maps. The first was not,
but the same cause is likely. So **no gain is shown for a runner without one**.

A module that holds much memory can be affected too. In the example module, with
up to 262,144 accounts held and 2,000 chosen at random written in each of 32
banks, all of 9,000 ordinary new roots took less than 1 ms with the policy.
Without it 6 of 9,000 took longer, at most 2.4 ms.

The policy does not bound the module's own work. If 60 banks above the root all
wrote the same 2,000 accounts, a root that also drops a losing fork took about
1 ms, with the policy or without. A root that drops none took about 0.5 ms, and
over 1 ms only at the start: the first one of each run, and once the second.
With 32 such banks and the policy, 2 of 2,000 took over 2 ms later in a run, for
a reason not known.

## Install or replace a module

Set `MODULE_SHA256` to the digest of the reviewed original, brought to the host
separately from the file, never computed from the installed copy:

```bash
: "${MODULE_SHA256:?set it to the reviewed digest}" &&
    sudo install -o root -g root -m 0644 target/release/libmev_placeholder_module.so /opt/mev/lib/module.so.new &&
    echo "$MODULE_SHA256  /opt/mev/lib/module.so.new" | sha256sum --check --strict &&
    sudo mv -T /opt/mev/lib/module.so.new /opt/mev/lib/module.so
```

If it succeeds, put the same digest in the environment file. A running service
takes the new module or configuration with `sudo systemctl restart mev-runner`,
which leaves a gap in the feed. Roll back the same way.

- **Never write to a module in place** while a runner uses it, by a rebuild
  either. The service's user must not be able to write to it or its directory.
- **The digest covers only that file**, not the libraries it needs
  (`readelf -d` lists them).
- **`$ORIGIN` is not the module's directory when a digest is given.** Link such
  a library statically, or use an absolute `RUNPATH` that only root can write.

## Pool cache file

A module can keep the set of accounts it tracks in a file, so that it has the
set back at once after `systemctl restart mev-runner`, a crash or a validator
restart ([DESIGN.md](DESIGN.md)). The example module does this for every account of its
`owners` when it gets a path:

```bash
MEV_RUNNER_ARGS="--set owners=<hex key> --set cache=/run/mev-runner/pools.cache --set cache_label=mainnet"
```

| Key | Default | Meaning |
| --- | --- | --- |
| `cache` | none: no cache | path of the file |
| `cache_entries` | 4096 | most accounts the file holds |
| `cache_bytes` | 16777216 | bytes for account data, in steps of 64 per account |
| `cache_label` | empty | your name for the cluster; a file with another label starts empty |
| `cache_empty` | 0 | 1 starts this run with an empty file |
| `cache_fill_dir` | none: no archive fill | directory for `fill.request` and `fill.result` (`mev-snapshot-fill --dir`) |

- **Where.** A tmpfs directory that only the runner's user can enter. The
  shipped unit has `RuntimeDirectory=mev-runner` with
  `RuntimeDirectoryPreserve=yes`, so `/run/mev-runner` outlives a stop and a
  restart of the unit. A reboot loses the file; that is intended. The file is
  created with mode 0600.
- **Size.** 4,096 + 128 × `cache_entries` + `cache_bytes` bytes, taken in full
  when the file is created. On tmpfs that is memory from then on, whether a
  runner is up or not, so leave room for it. A file system without that much
  room is reported and the module runs without a cache. Changing either size
  starts the file empty. The module also keeps a table of the keys and a list
  of free places in its own memory, about 66 to 72 bytes for each of
  `cache_entries`, taken once at the start.
- **`MemoryMax` of the runner's unit.** At least 4,096 + 200 ×
  `cache_entries` + `cache_bytes` bytes + 1 GB: the pages of a file on tmpfs
  count for the unit that creates it. The shipped 4G is for up to 2,000,000
  entries with 2.5 GB of data. The 1 GB also covers what the open of a full
  file takes for a moment; that was measured with 3.4 million entries in a
  file for 8 million, so measure again for a file well above 10 million. On a
  disk file system the file does not need to fit.
  - *An example, not a recommended size:* 6,500,000 entries and 5.5 GB of data.
    Slots 0.83 GB + data 5.5 GB + table of keys 0.47 GB + 1 GB = 7.8 GB, so
    `MemoryMax=8G` for the runner. A file of this size that is full counts
    8.4 GB toward `--max-bytes` of `mev-snapshot-fill` (its data and 448 bytes
    for each account), which is within the default of 8 GiB.
  - *How a limit that is too small looks:* the kernel kills the runner while it
    creates the file, and again at every start. `systemctl status mev-runner`
    shows `(Result: oom-kill)`, the journal "killed by the OOM killer". The
    restart counter of the unit goes up every few seconds.
  - *Check the limit with a new file.* The pages of a file that an earlier
    start left do not count for a unit that is started later, so with such a
    file any limit seems to do. The fault then shows when the file is made
    anew: after a reboot, with another size or label, with `cache_empty=1`.
    Start once with `cache_empty=1`, or stop the unit and delete the file
    first. Both lose the stored set.
- **Memory of the host during a fill.** With everything on tmpfs these add up
  while `mev-snapshot-fill` answers the module:

  | What | Bytes |
  | --- | --- |
  | cache file | 4,096 + 128 × `cache_entries` + `cache_bytes` |
  | the module's table of keys | 72 × `cache_entries`, at most |
  | the result and the tool's own table, together | at most the tool's `--max-bytes`: the table is given back while the result grows |
  | an old result that the module still has open | its data and 96 for each account, until the module closes it |

  Example, measured on a mainnet archive of December 2026 with the pool
  accounts of seven programs as the filter: 5.06 million accounts with
  3.85 GB of data. With a cache file for 6,000,000 entries and 5 GB that is
  5.8 + 0.4 + 5.4 GB, and for a short time 4.3 GB more for an old result. The
  last two rows are gone after the fill. The runner's unit needs `MemoryMax=7G`
  for that file.
- **Same version on both sides.** Validator and runner must both be of a
  version with the clock word ([feed-format.md](feed-format.md#312-caught_up-kind-12-32-bytes)), or the last complete slot does not
  move and no gap is ever closed. With an older validator the runner says so
  five seconds after it is live (`mirror_clock=0`) and its stats line keeps
  `caught_up=0`. An older runner with a new validator says nothing and can miss
  a loss on a ring that was just taken into use.
- **Same host, same time namespace.** Runner and validator compare readings of
  `CLOCK_MONOTONIC`. In containers they must share the host and the time
  namespace.
- **One runner per file.** A second one waits a quarter of a second for the
  first to let go, then runs without a cache and logs it.
- **A module that cannot keep up stops the file's last complete slot.** Above
  what the module can handle the rings never run empty, the runner's
  `caught_up_age_ms` grows with every stats line, the module's `l_age_s` grows
  with it, and records are lost (`dropped`). The set in use stays right, since
  the module reads again after a loss, but a restart then has a longer gap to
  close, and about 32 rooted slots behind it can no longer be closed. Give the
  module less to do (fewer owner programs) or a CPU of its own.
- **Banks without all of their writes, again and again, hold it back too.** A
  transaction with more writes than a record holds, or a loss, makes the module
  read every account again. If that happens more often than one read takes, the
  last complete slot follows the root at the distance of one read (about 20 s
  for 2 million accounts). The module's `reads_short` then grows with every
  stats line and `l_age_s` stays at about that value; METRICS.md tells it from
  other causes.
- **Full is reported, not silent.** The module's `pools` stats line counts
  `full` and shows `entries_missing=1`. From then on every start reports
  `pool set incomplete` until the file is started empty or filled completely.
- **The file knows its ledger by the validator's shred version.** A file made
  under another one (another cluster, or this cluster before a hard fork)
  starts empty by itself, and the log says so. One case is yours: a test
  ledger made again with the same genesis and hard forks has the same shred
  version and needs an empty file. Start it with `cache_empty=1` once and
  remove the key again.
- **A validator that states no shred version** (one before control protocol
  1.3; the runner logs `shred version 0`) gives a file no last complete slot:
  the file is used, every start logs `pool set incomplete`, and that stays so
  for the file until it is filled under a validator that states one.
- **A file that cannot be used never stops the module.** Locked, damaged,
  written by something else, or not readable: the module logs the reason and
  runs without it. A file with other content is never overwritten; move it
  away. On a disk file system a power loss can leave a new file with its
  length and without its header, because the order of the writes holds for a
  killed process and not for a lost page cache; that file is all zero bytes
  and is reported as foreign until it is deleted. On tmpfs, which the shipped
  unit uses, this cannot happen.
- **Archive fill (`cache_fill_dir`).** When `cache_fill_dir` is set beside a
  running `mev-snapshot-fill --stay --dir <dir>` (see
  `docs/mev/mev-snapshot-fill.service`), a start without L, with
  `entries_missing=1`, or after a gap the validator can no longer list (about
  32 rooted slots) writes `fill.request` with `S` (and `has_through=L` only
  when `entries_missing=0`), reads `SysvarS1otHashes` at its root to verify
  the result's ledger, stores entries where the higher slot wins (file wins on
  equal slot), and completes L once P reaches the archive slot after
  `CAUGHT_UP` (storing L, clearing `entries_missing`, and removing both fill
  files). If an account cannot be kept (`NotKept`: cache file or module watch
  list full), the fill request is withdrawn without moving L or clearing
  `entries_missing` and logged once with what to raise. Without
  `cache_fill_dir` (or without a stated shred version), an incomplete gap logs
  `pool set incomplete` and runs on with what it has and what the feed shows it.

## Record the feed

`mev-feed-recorder` is a module that writes every record of the feed to files,
unchanged and with its time stamps. A validator has one runner and a runner has
one module, so while it records, no other module gets the feed of that
validator.

**Do not record to the disk that holds the ledger or the accounts.** A recording
writes all the time and brings its data to the disk every 32 MiB, and the
validator's own writes would wait for that. Use another disk, not another
directory or partition.

Build it with `./cargo build --release --locked -p mev-feed-recorder`, install
`libmev_feed_recorder.so` as [above](#install-or-replace-a-module), and give the
runner the path of a settings file:

```bash
MEV_RUNNER_ARGS="--set settings=/etc/mev-runner/recorder.conf"
```

```ini
# The subscription. At least one of owners, accounts, full_write_set, or want_deshred.
owners=<64 hex digits>,<64 hex digits>
accounts=<64 hex digits>
full_write_set=0
want_deshred=0
deshred_all=0

dir=/srv/mev-recordings
# At least one of max_bytes and max_secs, and min_free_bytes, must be set.
max_bytes=500000000000
max_secs=86400
min_free_bytes=200000000000
# Accounts to read at the start besides `accounts`, one key per line.
keys_file=/etc/mev-runner/recorder-keys
```

| Key | Default | Meaning |
| --- | --- | --- |
| `owners`, `accounts` | none | the subscription; a line may be repeated |
| `full_write_set`, `want_deshred`, `deshred_all` | 0 | 1 sets the flag of the subscription (`deshred_all=1` requires `want_deshred=1`) |
| `max_account_bytes` | no limit | can only lower the validator's limit |
| `dir` | required | existing directory, writable for the runner's user |
| `max_bytes` | this or `max_secs` | most bytes of **all** recordings in `dir` together |
| `max_secs` | this or `max_bytes` | most seconds of one recording |
| `min_free_bytes` | required | bytes the recorder always leaves free on that file system |
| `keys_file` | none | accounts read once, so that a replay knows them from the start |
| `buffer_bytes` | 536870912 | memory for records the disk has not taken yet |
| `segment_bytes` | 4294967296 | a new file is begun at this size |
| `stats_secs` | 10 | period of the log line; 0 leaves the final one |

Without the file, with an unknown key in it, or with a limit that is reached
already, the module does not start: the runner logs why and exits with 4.

- **The unit.** The shipped one makes the whole file system read-only. Add
  `ReadWritePaths=/srv/mev-recordings`. `MemoryMax` must hold `buffer_bytes`,
  which is taken in full, and `AllowedCPUs` needs a second CPU besides `--cpu`
  for the thread that writes.
- **How much.** With one token program subscribed and no full write set, two
  runs of an hour on mainnet had 1.9 and 3.0 MB/s, that is 165 to 255 GB a day,
  and up to 4,200 records in a second. Nobody has measured `full_write_set=1`
  yet; expect several times as much and watch the first recording.
- **At a limit** the recorder ends the file in order, logs
  `recorder: ended, max_bytes is reached` (or which limit it was) and records
  nothing more. The module stays loaded, so that systemd does not start a new
  recording. Every restart of the runner or the validator begins a new one:
  `max_secs` then counts from 0, while `max_bytes` and `min_free_bytes` go on
  holding.
- **The disk is too slow.** The feed is never held up. Records the buffer has no
  room for are dropped, and the file says which. In the stats line
  `queued_blocks` grows first (one block is 1 MiB), then `dropped` is no longer
  0. Recording goes on when half of the buffer is free again.
- **The disk refuses a write.** The recorder logs it once, counts it in
  `write_errors` and tries again every second. If the disk fails to store what
  it had taken already, the recording ends.
- **Ready for a replay** from the moment `marks=1` is in the stats line: the
  banks are known and all accounts of the key list were read. That needs the
  root to pass the banks that existed at the start, about 15 seconds on mainnet.
  After a loss the recorder reads everything again and sets another mark.
- **After a crash or a kill** the files can be read up to the last whole block.
  Blocks are written when they are full and after a quarter of a second. After a
  power loss up to about 34 MiB at the end can be missing. If whole blocks
  follow a damaged place, or more than that, it may be damage or a power loss,
  and reading the files fails there.
- The files hold what the feed holds, and are created with mode 0600.

The format is described in the documentation of the crate `mev-feed-file`.
Files of version 1 stay readable by later versions.

## Replay a recording

`mev-feed-replay` takes the validator's place towards `mev-runner` and plays a
recording to a module: the same shared memory and control socket, the same
records on the same rings, and answers to `GetBanks` and `GetAccounts`. It needs
no validator. Run it on a development host, not beside a validator.

```bash
./cargo build --release --locked -p mev-feed-replay -p mev-runner
# 1. The state to start from, made from the recording itself.
mev-feed-replay start-file --recording /srv/mev-recordings --out start.mevfeed
# 2. The replay. It waits for a runner.
mev-feed-replay play --recording /srv/mev-recordings --start start.mevfeed \
    --socket /tmp/replay/mev.sock --mode original
# 3. The runner with the module, in another terminal, without changes.
mev-runner --socket /tmp/replay/mev.sock --module <lib.so>
```

The directory of the socket must belong to the user alone (mode 0700). With more
than one recording in the directory, `mev-feed-replay list` shows their ids and
`--id` names one.

**The start file** holds one rooted bank and accounts as of it. The command
takes the first root at which the recorder had read its whole key list
(`marks=1` above), or the first at or above `--from-slot`. The replay begins with
the first bank on top of it. It refuses a start file that does not join the
recording: one of another recording, one whose slot was not a root, or one with
a bank above it that the recording has only in part.

**The mode** has to be given, and the program prints it at the start and at the
end.

- `original`: every record at its distance from the first one. Time is never
  held. A module that is too slow loses records, as with a validator, and the
  last lines count them. Only a full ring of the bank events (ring 3) stops the
  replay.
- `fast`: as fast as the module takes the records. A full pool ring (4 and above)
  is waited for, and time stands still from the moment an answer is looked for
  until the reply is out. A module can still be behind by what the rings hold
  (1 MiB each, `--ring-bytes`). The rings of the standalone stores and the bank
  events (2 and 3) are not waited for: if one of them is full, the replay stops
  and says so. Larger rings help.

| Option | Meaning |
| --- | --- |
| `--table FILE` | for each record: its ring and sequence here, its sequence and `publish_ns` in the recording |
| `--unanswered FILE` | keys the module asked for that could not be told, in the form of `keys_file` |
| `--allow-stale` | also give accounts as they were last known, if their later writes are not recorded |
| `--missing-stays-missing` | also give an account that was closed or did not exist as missing in later banks, although its creation may not be recorded |
| `--unknown-as-missing` | report an account of which nothing is known as one that does not exist |
| `--linger-ms MS` | how long the session stays after the last record (1,000) |

**The same as recorded** are kind, body, `commit_seq`, ring and the order on each
ring. Different are `publish_ns`, which is the time of the replay, the sequence
numbers, which count from 0, and the generation. The host asks for the bank
status every 100 µs, so in the fast mode several can become one. The records of
the runner itself (`LOSS`, `CAUGHT_UP`) come from the runner that takes part.

**`commit_seq` of a reply.** The records have the recorded one, but a validator's
also counts between them, and that is not in the recording. The replay sets it
from the writes it has played and those it has read ahead, which is at least the
next 100 ms:

- In a longer quiet time and at the end of the recording it stands one above the
  last recorded write, as the validator's does if it has published nothing that
  was not recorded. It stands still there. A module that asks again until a reply
  has a number higher than that gets none before the next writes, and after the
  end none at all.
- While records follow each other it can be lower than in the validator: by the
  number of standalone stores that were read ahead, and not above a write that
  took its number early and comes late. So a reply from a bank that was just
  frozen can have a lower number than that bank's own last writes. Do not take
  such a number as a sign that the writes are missing in the reply.
- It can be too high for a write that was published more than 100 ms after it took
  its number, and for one that comes just behind standalone stores with higher
  numbers after a quiet time. A module that orders `LIVE` replies by it can then
  take such a write for older than the reply. Replies from a frozen bank, the
  only ones to build on, are not affected.

**Losses.** Records missing on a commit ring or on the ring of the standalone
stores are missing again, with the same count at the same place. Losses on the
dedicated deshred ring (`LOSS_FLAG_DESHRED`) do not invalidate committed account
baselines during replay. After a loss of
bank events or bank status, or of records that had no ring or not the lock of
one, the replay stops and says so.

**The subscription** of the module can be the recorded one or a narrower one,
which gets what a validator would have published for it. A wider one ends the
replay with a message.

**What it cannot answer.** A `GetAccounts` ends as `ABORTED` at the first account
it cannot tell, never with a guess. That is an account
- that neither the start file nor a recorded write has,
- whose last write was recorded without its data or only in part,
- that can have been written in a loss and was not read since,
- of a program that was not subscribed, in any bank after the one it was read
  from. `--allow-stale` gives these,
- that was closed, or did not exist in the bank it was read from, in any bank
  after that, unless its key was subscribed: a program that was not subscribed
  can have created it without a record. `--missing-stays-missing` gives these as
  missing, and so does `--allow-stale`. Use the first for a module that knows
  that only a subscribed program can create the accounts it asks for. The last
  lines count what was answered this way.

`--unanswered` collects the keys, so that the next recording can have them in its
`keys_file`. `GetChangedAccounts` always gets `NOT_AVAILABLE`. Injected
transactions are not executed and get no result.

**What the rings went through.** `mev-feed-replay rings --recording DIR` prints for
each ring the records, the bytes, the losses by cause, the gaps of the recorder
and the highest fill in bytes, to be compared with `--mev-feed-ring-bytes`. The
fill is an estimate, worked out from publish and receive times, and not a reading
of the ring. It leaves out the bytes that stay
unused where a ring wraps, and a record counts from just before it is copied into
the ring. Records in a gap are not known and not counted.

Its last line checks the `commit_seq`: how many numbers are not in the file, and
how many of them neither a loss nor a gap accounts for. It looks from the first
`SUBSCRIPTION_ACTIVE` to the last write that is 100 ms older than the last
`CAUGHT_UP`. A loss says how many records are missing and between which others of
its ring, not which numbers they had; a missing number that fits one is taken as
part of it. So the count can be too low after losses, above all of records that
had no ring, which fit any number, and is exact without losses.

The exit status is 0 if the recording was played to its end, 3 if the replay had
to stop before (the last line says why), 1 if it could not begin and 2 for wrong
arguments.

## Status and detach

Run this as the validator's user. `LEDGER` is the ledger directory:

```bash
python3 - "${LEDGER:?set LEDGER to the ledger directory}" "${METHOD:-mevStatus}" <<'PY'
import json, os, socket, sys
ledger, method = sys.argv[1:]
os.chdir(ledger)  # keeps the socket address short
request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": []}
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as admin:
    admin.settimeout(10)
    admin.connect("admin.rpc")
    admin.sendall(json.dumps(request).encode())
    # One line. The socket stays open for writing until it has arrived.
    with admin.makefile("rb") as replies:
        reply = json.loads(replies.readline())
if "error" in reply:
    sys.exit(f"{method}: {reply['error']}")
print(json.dumps(reply["result"], indent=2))
PY
```

With a runner attached, `configured`, `accepting` and `attached` are `true`.
`protocolVersion` is the control protocol version the session runs at, for
example `1.5`: the validator's and the runner's majors are equal and the
minor is the lower of the two. Protocol 1.2 added the request
`GetChangedAccounts`. A runner and a validator of 1.1 and 1.2 work together
in either combination: the session runs at 1.1, the runner answers the
module's `GetChangedAccounts` with `MEV_UNAVAILABLE` without sending it, and
the module reads accounts the way it does at 1.1. Protocol 1.3 added the
validator's shred version, which the runner logs at attach
(`shred version 0` means the validator did not state it) and hands to the
module. A runner and a validator of 1.2 and 1.3 work together in either
combination; the module then sees no shred version. Protocol 1.4 appended the
validator's dedicated deshred ring ID (`Welcome.deshred_ring_id`), enabling
`LOSS_FLAG_DESHRED` tagging on deshred ring losses. A runner and a validator of
1.3 and 1.4 work together in either combination (`deshred_ring_id = 0` at 1.3).
Protocol 1.5 assigned `Welcome.capabilities` (`WELCOME_CAP_INJECT = 1 << 0` when
`--mev-inject` is enabled, `0` otherwise) in place of 1.4's trailing 4-byte zero
pad (keeping `Welcome` at 224 bytes), which `mev-runner` exposes as
`MEV_HOST_CAP_INJECT` (`1ULL << 0`) on ABI 1.1+ `MevHost.capabilities` and uses
to open `MevHost.inject` (returning `MEV_UNAVAILABLE` without touching shared
memory when `--mev-inject` is off or when talking to a `<= 1.4` validator). A
`>= 1.5` validator writes `capabilities = 0` when the negotiated minor is `< 5`,
so 1.4 and 1.5/1.6 work together in either combination. Protocol 1.6 assigned
bit 1 (`WELCOME_CAP_GATE = 1 << 1`, exposed on ABI 1.2 `MevHost.capabilities`
as `MEV_HOST_CAP_GATE = 1ULL << 1`) and inject-ring record kind `2`
(`GateDecision`) whenever `--mev-inject` is enabled; a 1.6 validator leaves bit
1 zero when talking to a 1.5 runner.
The query counters are in
[METRICS.md](METRICS.md#query-channel). `moduleName` and `moduleVersion` are what the
module says about itself, or `null` if it says nothing or the runner is of
protocol 1.0. A runner built before protocol 1.1 existed (before
`protocolVersion` appeared in `mevStatus`) is refused with code 1 and exits
with 3: upgrade the runner together with the validator.
`METHOD=mevDetach` requests the end of the session: the runner exits with 2.

## Runner exit codes

| Code | Meaning |
| --- | --- |
| 0 | SIGTERM or SIGINT, even if the validator ends the session while the runner stops, or `--help` |
| 2 | detached, validator not reachable, attach refused with code 2 to 5, or a resource limit |
| 3 | protocol or version mismatch, attach refused with code 1, or regions above the `--max-*` limits |
| 4 | the module did not load, has another digest or ABI, or refused its configuration |
| 64 | wrong options, a CPU that is not allowed, running as root, or `PR_SET_NO_NEW_PRIVS` refused |

If the session ends and a signal arrives at about the same time, the code is 2
if the runner noticed the end first, else 0. A protocol or module failure that
it finds before it has sent its goodbye keeps its own code, and the goodbye may
then be missing. If the signal comes within a few ms of a new subscription,
the validator can count the end as `detach_disconnect` instead of
`detach_goodbye`; the code is still 0.

The unit restarts the runner after 2, but not after 0, 3, 4 or 64. Attach
refusals: 1 protocol or version, 2 wrong uid, 3 too soon, 4 too many retired
sessions held, 5 no resources or too many unreleased sessions.

### How soon a runner can attach again

The validator refuses a runner that comes too soon (code 3, runner exit 2):

- **After a session of at least 10 s**, a new runner can attach at once.
- **After a shorter one**, the wait doubles: 2 s after the first, then 4, 8, 16,
  32 and at most 60 s for each further short one in a row. It counts from the
  moment the validator admitted the short session, not from its end. A session
  of at least 10 s sets it back to 1 s, the least time between any two attaches.
- **An attempt that never became a session counts as a short one.** A module that
  exits, aborts or hangs in `mev_create` is such a case. In tests with a runner
  that kept trying, the next one attached about 2.25 s after a first failure:
  2 s of waiting, the rest the time between tries and the start.

There is no feed during the wait. Nothing tells a runner when it ends; the unit
tries every 5 s. So after a module has kept crashing early, the fixed one can
have to wait for about a minute. Restarting the runner does not shorten that.

Once it is attached, the activation of its subscription can wait for one query
of the session before it, if the validator is still reading the answer.

## Detach reasons

The `detach_*` fields of `mev-feed` count the ends by reason, each sample those
since the previous one. The log is not a count: the validator logs the index
when a session ends, unless the [limit](METRICS.md#the-hosts-operator-log) or
the log filter leaves the line out or its session thread is stuck. The runner
can report a detach code, 1 to 6 with the same meaning, only if it received the
detach and its exit is orderly. A runner that is forced to exit does not.

| Index | Metric | Cause |
| --- | --- | --- |
| 0 | `detach_disconnect` | the connection ended without a goodbye |
| 1 | `detach_replaced` | another runner attached |
| 2 | `detach_watchdog` | no heartbeat for 2 s |
| 3 | `detach_protocol` | the runner broke the protocol |
| 4 | `detach_admin` | `mevDetach` |
| 5 | `detach_budget` | the session cost the validator too much, or its subscription could not be indexed: [see below](#what-to-do-about-a-budget-detach) |
| 6 | `detach_shutdown` | the validator is stopping |
| 7 | `detach_goodbye` | the runner was stopped |

A runner can also receive code 2 if it is not ready within 1 s, or 4 if a BAM
URL is set. No session has started then, and none is counted.

### What to do about a budget detach

The runner only learns code 5. The cause is in the validator's log line, for
example `cause tap_share: measured 25000 ppm, limit 20000 ppm`, and is
[counted](METRICS.md#budget-detaches-name-their-cause) in `mev-feed` and
`mevStatus`. The `mevStatus` counts run since the host started.
`lastTapShareDetachPpm` is the measured share of the last `tap_share` end, or 0
if there was none.

| Cause in the log | `mevStatus` | What to do |
| --- | --- | --- |
| `tap_share` | `detachBudgetTapShare` | the feed took more than the configured limit (2% by default) of the last five windows of a validator thread, or of a [statistics slot that threads shared or reused](METRICS.md#service-windows-the-validators-default-tap-share-budget): narrow the subscription by requesting fewer accounts, programs or record types |
| `wake_limits` | `detachBudgetWakeLimits` | validator threads had to wake the runner too often, or for nothing. If its `--idle` option sets `after` below 50, remove that; otherwise [set a higher `after`](#how-the-runner-waits), or use `--idle spin`, which never parks but takes a whole CPU. Also check that the runner gets its CPU promptly: one kept waiting after a wake still counts as parked |
| `subscription_keys`, probe limit | `detachBudgetSubscriptionKeys` | the host could not place these keys in its table: attach again, and if it repeats, change or reduce the keys |
| `subscription_keys`, not allocated | `detachBudgetSubscriptionKeys` | the validator could not allocate the table: check the memory of the host |

The measured share is that of the five windows together, so one short
interruption normally does not end a session. With the default limit and five
windows of exactly one second, 100 ms are allowed: if four are empty, 10% of the
fifth passes and more is over the limit. Windows can last longer than a second,
and the allowance is 2% of their actual total. The largest single window is in
`max_thread_tap_share_ppm` of `mev-feed`, which can be above the limit without a
detach.

On the validator's default route most calls are sampled, so the validator first
only suspects a session over the limit. It then times every call for five windows
and ends the session only if it is over the limit in those too. `mev-feed` counts
both as `tap_share_suspicions` and `tap_share_confirmed`, and gives the last
share of the attached session as `live_tap_share_ppm`. Suspicions alone need no
action. If they repeat and `live_tap_share_ppm` stays near the limit while
`live_tap_share_exact` is true, the subscription is close to being ended.
[METRICS.md](METRICS.md#a-suspicion-is-checked-before-a-detach) has the details.

The measured share is rounded down to a whole ppm. A session just over the limit
can therefore show the same number for both.

## MEV and BAM exclude each other

- **Startup** fails if `--mev-socket` or `--mev-inject` is combined with a
  `--bam-url`, for a node or a registry. An empty `--bam-url` is allowed.
- **At run time** a validator started with MEV refuses to set a BAM URL.
  Clearing it is always allowed:
  `agave-validator --ledger "$LEDGER" set-bam-config --bam-url ""`. To use BAM,
  restart without the `--mev-*` options.
- **BAM discovery** selects no node while MEV is installed, and no runner is
  attached while a BAM URL is set.

`mevStatus` shows `bamExcluded: true` while MEV blocks a BAM URL. A program that
embeds the validator library and opens its own BAM session is not covered: it
must keep MEV off meanwhile.
