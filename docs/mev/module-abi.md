# Out-of-Process MEV Module ABI (v1.2)

This document is the normative reference for authors writing a module loaded by
`mev-runner`. The companion wire-format specification is
[feed-format.md](feed-format.md); operator setup and confinement are in
[OPERATOR.md](OPERATOR.md).

The canonical C header is
[`mev-api/include/mev_module.h`](../../mev-api/include/mev_module.h). A module
can be written in C, C++, Rust, or any language that speaks the C ABI using
only that header — no Rust toolchain or validator crates are required. A
minimal standalone C example is in
[`docs/mev/examples/minimal_module.c`](examples/minimal_module.c).

## 1. Platform and Trust Model

### 1.1 Supported target

ABI major 1 targets 64-bit little-endian Linux (`sizeof(void*) == 8`,
`sizeof(size_t) == 8`, 8-byte function pointers, POSIX `CLOCK_MONOTONIC`). All
multi-byte wire integers described in [feed-format.md](feed-format.md) are
little-endian.

### 1.2 Trust boundaries

- **Validator and runner**: separate OS processes communicating over a Unix
  domain socket and two sealed shared-memory `memfd` regions (`V` read-only in
  the runner, `R` read-write in the runner). The validator treats the runner
  and module as untrusted; a slow, crashing, or misbehaving module can cause
  ring overruns (`LOSS`) or session detach, never validator progress loss.
- **Runner and module**: one OS address space (`dlopen`). The runner cannot
  sandbox memory corruption inside the module; process isolation is the
  boundary.
- **Operator and module**: loading a module grants it the entire subscribed
  feed (including transactions executed as leader before a block is public) and
  whatever host resources the runner user can reach. The runner does not verify
  authorship; operators pin the exact module binary with `--module-sha256`.

## 2. Versioning and Compatibility

### 2.1 Version encoding

All ABI, feed, and control-protocol versions are packed into a `uint32_t` with
the major version in the high 16 bits and the minor version in the low 16 bits:

```c
#define MEV_VERSION(major, minor) \
    ((((major) & 0xFFFFu) << 16) | ((minor) & 0xFFFFu))
#define MEV_VERSION_MAJOR(version) (((version) >> 16) & 0xFFFFu)
#define MEV_VERSION_MINOR(version) ((version) & 0xFFFFu)

#define MEV_ABI_MAJOR 1u
#define MEV_ABI_MINOR 2u
#define MEV_ABI_VERSION MEV_VERSION(MEV_ABI_MAJOR, MEV_ABI_MINOR)

#define MEV_FEED_VERSION_1_0 MEV_VERSION(1u, 0u)

#define MEV_HOST_CAP_INJECT (UINT64_C(1) << 0)
#define MEV_HOST_CAP_GATE   (UINT64_C(1) << 1)

#define MEV_GATE_DECISION_DONE_NO_ARB   0u
#define MEV_GATE_DECISION_PENDING_BUILD 1u
#define MEV_GATE_DECISION_BODY_BYTES    88u
```

These macros are unsigned integer constant expressions without casts and may be
used in `#if` directives. Displayed versions are written `major.minor` (for
example, `0x00010002` is `1.2`, `0x00010001` is `1.1`, `0x00010000` is `1.0`).

### 2.2 ABI compatibility rule

`mev_abi_version()` returns `MEV_ABI_VERSION` of the header the module was
compiled against. The runner calls `mev_abi_version()` before resolving any
other symbol and loads the module **only if**:

```text
MEV_VERSION_MAJOR(module_abi) == MEV_VERSION_MAJOR(runner_abi)
&& MEV_VERSION_MINOR(module_abi) <= MEV_VERSION_MINOR(runner_abi)
```

Otherwise, `mev-runner` logs a message naming both versions and exits with code
`4`. A pre-1.0 module returning scalar `1` decodes as `0.1` and is refused.

Within ABI major 1:

- `MevHost` grows only by appending new fields at the end; existing fields
  never change offset, size, or meaning.
- `MevHost.abi_version` carries the runner's `MEV_ABI_VERSION` and
  `MevHost.size` carries the runner's `sizeof(MevHost)`.
- A module reads only fields defined in the header it was compiled against and
  never reads past its own `sizeof(MevHost)`.
- A defensive module targeting ABI `1.1` should verify in `mev_create` that
  `MEV_VERSION_MAJOR(host->abi_version) == MEV_ABI_MAJOR`,
  `MEV_VERSION_MINOR(host->abi_version) >= MEV_ABI_MINOR`, and
  `host->size >= sizeof(MevHost)` before reading any subsequent field, and
  return `NULL` if any check fails.
- **ABI `1.0` / `1.1` <-> `1.2` compatibility**:
  - An ABI `1.0` (`0x00010000`, `size >= 104`) or ABI `1.1` (`0x00010001`,
    `size >= 112`) module loads and runs unchanged on an ABI `1.2` runner
    (`host->size == 120`).
  - A module using the ABI `1.2` header (or `mev_api::abi::Host`) that checks
    `host->size >= 112` before reading `capabilities` and
    `host->size >= 120 && (host->capabilities & MEV_HOST_CAP_GATE) && host->gate_decision != NULL`
    before calling `gate_decision` remains cleanly compatible with ABI `1.0`
    and `1.1` host tables. `mev_api::abi::Host::gate_enabled()` returns `false`
    and `Host::gate_decision(...)` returns `Err(Refused::Unavailable)` on older
    host tables or when the validator did not advertise `WELCOME_CAP_GATE`.

### 2.3 Feed version independence

`MevHost.feed_version` is the feed format version stated by the validator in
`Welcome` (`MEV_FEED_VERSION_1_0` is `1.0`). The runner forwards it unchanged
and attaches only to validators of feed major `1`. A module may receive a newer
feed minor than the one it was written for and **must** follow the forward-
compatibility rules in [feed-format.md](feed-format.md#12-forward-compatibility-rules):
ignore unknown record kinds, ignore unknown flag bits, skip unknown `TX_COMMIT`
extension sections, ignore trailing payload bytes after the known body, and
always use the `len` parameter rather than assuming a fixed record size.

## 3. Data Types and Constants

### 3.1 Return status codes

Returned by `inject`, `subscribe`, `query`, and `gate_decision`:

| Constant | Value | Meaning |
| --- | ---: | --- |
| `MEV_OK` | `0` | Accepted (for `subscribe`: queued, not yet applied). |
| `MEV_DROPPED` | `-1` | Dropped because the target ring is full (`inject`, `query`, and `gate_decision`; never returned by `subscribe`). |
| `MEV_INVALID` | `-2` | Invalid argument (malformed payload, wrong `generation`, non-monotonic `request_id` on `inject`, unknown `decision` code on `gate_decision`, bad pointer/length, or unknown query kind). |
| `MEV_CLOSED` | `-3` | Host does not accept this call because the channel or runner is closing or has closed. |
| `MEV_UNAVAILABLE` | `-4` | Request is well-formed, but the session does not serve it (`inject` when validator `--mev-inject` is disabled / `MEV_HOST_CAP_INJECT` is not set, `gate_decision` when `MEV_HOST_CAP_GATE` is not set or `host->size < 120`, or `query` for a kind unsupported by the session's negotiated control protocol minor). Nothing was written to shared memory. Older runners that predate a query kind return `MEV_INVALID`; treat both as unavailable. |

### 3.2 Query kinds

Passed as the `kind` argument to `MevHost.query`:

| Constant | Value | Minimum control protocol | Wire layout |
| --- | ---: | --- | --- |
| `MEV_QUERY_GET_ACCOUNTS` | `1` | `1.0` | [GetAccounts](feed-format.md#421-getaccounts-kind-1) |
| `MEV_QUERY_GET_BANKS` | `2` | `1.0` | [GetBanks](feed-format.md#422-getbanks-kind-2) |
| `MEV_QUERY_GET_CHANGED_ACCOUNTS` | `3` | `1.2` | [GetChangedAccounts](feed-format.md#423-getchangedaccounts-kind-3) |

### 3.3 `MevHost`

`sizeof(MevHost) == 120`, `_Alignof(MevHost) == 8` in ABI 1.2 (`112` bytes in ABI 1.1, `104` bytes in ABI 1.0):

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `4` | `abi_version` | `uint32_t` | Runner's `MEV_ABI_VERSION`. |
| `4` | `4` | `size` | `uint32_t` | Number of bytes the runner populated (`sizeof(MevHost)` of the runner: `120` in ABI 1.2, `112` in ABI 1.1, `104` in ABI 1.0). |
| `8` | `4` | `feed_version` | `uint32_t` | Feed format version delivered to this instance; constant for its life. |
| `12` | `4` | `shred_version` | `uint32_t` | Validator's shred version identifying cluster and hard forks, or `0` if not stated (control protocol `< 1.3`); constant for the instance's life. |
| `16` | `8` | `ctx` | `void*` | Opaque host context pointer passed as first argument to every callback. |
| `24` | `8` | `inject` | `int32_t (*)(void*, const uint8_t*, size_t)` | Submit an [InjectRequest](feed-format.md#43-inject-request) body (without ring header). Replies arrive as `INJECT_RESULT` records on ring `1` via `mev_on_record`. |
| `32` | `8` | `subscribe` | `int32_t (*)(void*, const uint8_t*, size_t)` | Replace the feed filter with a [Subscribe](feed-format.md#41-subscription-body) body (without socket envelope or `generation`). |
| `40` | `8` | `query` | `int32_t (*)(void*, uint16_t, const uint8_t*, size_t)` | Submit a query request (`kind` from section 3.2) without ring header. Replies arrive via `mev_on_record`. |
| `48` | `8` | `log` | `void (*)(void*, uint32_t, const uint8_t*, size_t)` | Emit a log line through the runner's stderr logger. |
| `56` | `8` | `now_ns` | `uint64_t (*)(void*)` | Read `CLOCK_MONOTONIC` in nanoseconds (same clock as `FeedPrefix.publish_ns`). |
| `64` | `8` | `generation` | `uint64_t` | Non-zero session generation; constant for the instance's life. |
| `72` | `32` | `identity` | `uint8_t[32]` | Validator identity pubkey; constant for the instance's life. |
| `104` | `8` | `capabilities` | `uint64_t` | Session capability bitmask (ABI `>= 1.1`; constant for the instance's life). Bit 0 (`MEV_HOST_CAP_INJECT = 1ULL << 0`) is set iff the validator advertised `--mev-inject` (`WELCOME_CAP_INJECT` in protocol `>= 1.5`); bit 1 (`MEV_HOST_CAP_GATE = 1ULL << 1`) is set iff the validator also advertised `WELCOME_CAP_GATE` (protocol `>= 1.6`, set whenever `--mev-inject` is enabled so `setMevGate` can arm at runtime without reconnect); bits `2..63` are reserved and `0`. |
| `112` | `8` | `gate_decision` | `int32_t (*)(void*, const uint8_t*, size_t)` | Optional fast-path market-gate signal (ABI `>= 1.2`, present when `size >= 120`): submit an 88-byte [GateDecision](feed-format.md#44-gate-decision-mevhostgate_decision-kind-2-on-inject-ring) body (`0 = DoneNoArb`, `1 = PendingBuild`) without ring header. Emits no `INJECT_RESULT` and does not consume per-slot inject budgets. |

None of the five base function pointers is ever `NULL`. `gate_decision` is
populated by ABI `>= 1.2` runners (`size >= 120`) and returns `MEV_UNAVAILABLE`
when `MEV_HOST_CAP_GATE` is not set. `host` is properly aligned for `MevHost`.

### 3.4 `MevModuleInfo`

`sizeof(MevModuleInfo) == 32`, `_Alignof(MevModuleInfo) == 8`:

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `name` | `const uint8_t*` | Pointer to static, immutable module name bytes. |
| `8` | `8` | `name_len` | `size_t` | Byte length of `name`. |
| `16` | `8` | `version` | `const uint8_t*` | Pointer to static, immutable module version bytes. |
| `24` | `8` | `version_len` | `size_t` | Byte length of `version`. |

## 4. Exported Functions

The runner opens the shared library once with `dlopen(..., RTLD_NOW | RTLD_LOCAL)`
before connecting to the validator, and **never** calls `dlclose`.

### 4.1 Required exports

```c
uint32_t mev_abi_version(void);
void*    mev_create(const MevHost* host, const uint8_t* cfg, size_t cfg_len);
void     mev_on_record(void* m, uint16_t kind, uint16_t flags, uint64_t seq,
                       uint32_t ring_id, const uint8_t* payload, size_t len);
void     mev_destroy(void* m);
```

1. **`mev_abi_version(void)`**
   - Resolved and called first, before any other symbol is looked up.
   - Returns `MEV_ABI_VERSION`.
   - Must not depend on any session state.

2. **`mev_create(host, cfg, cfg_len)`**
   - Called once per runner process after the session handshake (`Welcome`)
     succeeds and the runner has mapped shared memory.
   - `cfg` contains `"key=value\n"` UTF-8 lines constructed from `--set k=v`
     options in command-line order (`cfg` may be `NULL` when `cfg_len == 0`).
     Lines contain no NUL bytes; keys are non-empty; values may be empty and
     may contain `=`.
   - Returns a non-NULL opaque instance handle `m` on success, or `NULL` on
     initialization failure.
   - If `mev_create` returns `NULL`, `mev_destroy` is **not** called and the
     runner exits with code `4` (unless an external stop or signal was already
     pending during creation, in which case that stop determines the exit code).
   - Must return promptly (a pending stop starts the ~2 s shutdown timer even
     during `mev_create`).

3. **`mev_on_record(m, kind, flags, seq, ring_id, payload, len)`**
   - Called sequentially on the runner's single feed thread, never concurrently
     with itself or with `mev_destroy`.
   - `m` is the handle returned by `mev_create`.
   - `kind`, `flags`, `seq` come from the 16-byte ring record header (on
     runner-synthesized `CAUGHT_UP` and non-deshred `LOSS` records `flags` and
     `seq` are `0`; on `LOSS` records originating from the validator's
     dedicated deshred ring `flags` carries `LOSS_FLAG_DESHRED = 1 << 0` and
     `seq` is `0`).
   - `ring_id` identifies the source ring (`0..K-1` feed rings, `K` query-
     response ring, `0xFFFF_FFFF` for `LOSS` cause `NoRing` and `CAUGHT_UP`).
   - `payload` points to `len` readable bytes in a runner-owned private buffer,
     **never** directly into shared memory. No peer can mutate those bytes
     during the callback, even across ring cutover or session replacement.
     `payload` is valid **only** for the duration of the call; copy any bytes
     needed afterwards. `payload` may be `NULL` when `len == 0`.

4. **`mev_destroy(m)`**
   - Called at most once for the handle returned by `mev_create`, after
     `mev_on_record` callbacks have ceased and the host table has been closed.
   - Must stop and join all threads spawned by the module before returning,
     and release module-owned resources promptly.

### 4.2 Optional export: `mev_module_info`

```c
MevModuleInfo mev_module_info(void);
```

- Resolved by name after `mev_abi_version()` succeeds and before `mev_create`.
  Its absence is not an error.
- Must be callable from any thread at any time without calling the host.
- Both `(pointer, length)` views must point to immutable bytes valid for the
  lifetime of the process (for example, string literals).
- The runner reads at most the first 64 bytes of each string, replaces every
  byte outside printable ASCII (`0x20..=0x7E`) with `'?'`, logs them at load
  and in periodic stats lines, and forwards them to the validator in a
  `ModuleInfo` control frame (protocol `>= 1.1`) for `mevStatus`.
- A `NULL` pointer with a non-zero length is treated as unavailable (`-`); a
  `NULL` pointer with length `0` is an empty string (`""`).

## 5. Session Lifetime, Callbacks, and Shutdown

### 5.1 Single-session guarantee

ABI major 1 guarantees **one instance, one session**:

- `mev-runner` creates at most one module instance per process.
- When a session is detached or replaced, the runner ends callbacks, closes the
  host, calls `mev_destroy`, and exits with code `2`.
- Therefore `generation`, `identity`, `feed_version`, and `shred_version` are
  constant for the entire life of the instance.
- Any future runner that reuses a module across sessions will do so only if the
  module explicitly opts in via a new optional export, never by default.

### 5.2 Pointer and lifetime rules

- **Host table lifetime**: the `MevHost` struct, `ctx`, and all five function
  pointers remain valid for the life of the runner process. A module may copy
  `*host` and use it from its own threads.
- **Buffer views**: every `(pointer, length)` pair in either direction is
  either `length == 0` (pointer ignored, may be `NULL`) or a non-NULL pointer
  to `length` readable, initialized bytes that remain valid and unmodified for
  the duration of the call. `length` never exceeds `PTRDIFF_MAX`.

### 5.3 Host callback semantics

- **`inject(ctx, req, len)`**: non-blocking, callable from any thread (the
  runner serializes its inject ring writer and monotonic `request_id` check).
  `req` is an exact [InjectRequest](feed-format.md#43-inject-request) body
  (without ring header) with `generation == host->generation` and a strictly
  increasing non-zero `request_id`.
  - When `host->capabilities & MEV_HOST_CAP_INJECT` is set (`--mev-inject`
    enabled on the validator, control protocol `>= 1.5`), the runner publishes
    `KIND_INJECT_REQUEST` (`1`) onto the session's inject ring and wakes
    `mevInject` if parked; execution outcomes arrive as `INJECT_RESULT` records
    on ring `1` via `mev_on_record`.
  - When `MEV_HOST_CAP_INJECT` is `0` (`--mev-inject` off or validator below
    protocol `1.5`), well-formed requests return `MEV_UNAVAILABLE` (`-4`)
    without touching shared memory.
  - Returns `MEV_OK`, `MEV_DROPPED` (inject ring full; never blocks),
    `MEV_INVALID` (malformed payload, wrong `generation`, or non-monotonic
    `request_id`), `MEV_UNAVAILABLE` (`--mev-inject` not enabled for this
    session), or `MEV_CLOSED` (channel/host closed).
- **`subscribe(ctx, sub, len)`**: cold path. `sub` is a raw subscription body
  ([SubscribeHeader](feed-format.md#41-subscription-body) plus keys, without
  control frame header or `generation`).
  - `subscribe` replaces the entire filter.
  - `MEV_OK` means **accepted** by the runner, not yet applied by the
    validator. The runner keeps at most one unsent subscription (a newer call
    replaces the pending unsent one) and sends at most one `Subscribe` frame
    per 100 ms.
  - Wait for a `SUBSCRIPTION_ACTIVE` record carrying your newest `sub_version`;
    superseded intermediate versions may never produce a `SUBSCRIPTION_ACTIVE`.
  - `subscribe` never returns `MEV_DROPPED`.
  - `MEV_INVALID` leaves any previously accepted subscription intact.
  - Concurrent calls from multiple threads have unspecified winner order;
    serialize calls if you subscribe from more than one thread.
- **`query(ctx, kind, req, len)`**: non-blocking, callable from any thread
  (the runner serializes its query-request ring writer). `req` is the exact
  request body for `kind` with `generation == host->generation`. Replies arrive
  as `QUERY_REPLY`, `BANKS_REPLY`, or `CHANGED_REPLY` records via
  `mev_on_record`. On startup, `mev-runner` also issues an initial `GetBanks`
  with `query_id == 0`; its `BANKS_REPLY` arrives through `mev_on_record`.
  Returns `MEV_OK`, `MEV_DROPPED` (ring full), `MEV_INVALID` (bad kind, bad
  encoding, or wrong `generation`), `MEV_UNAVAILABLE` (valid kind unsupported by
  negotiated protocol minor), or `MEV_CLOSED`.
- **`log(ctx, level, msg, len)`**: writes `mev-runner: module[<level>]: <text>`
  to stderr, truncating messages at 4,096 bytes (` [cut]`) and escaping
  non-printable characters. `level` is passed through uninterpreted. Becomes a
  silent no-op once the host is closed.
- **`now_ns(ctx)`**: callable from any thread; returns `CLOCK_MONOTONIC` in
  nanoseconds. Continues returning the monotonic clock even after the host is
  closed and never touches shared memory.

### 5.4 Host close and shutdown sequence

On orderly shutdown (SIGTERM, SIGINT, Detach, or validator disconnect):

1. The feed loop stops issuing new `mev_on_record` calls and waits for any
   in-flight `mev_on_record` call to return.
2. The runner closes the host table: new `inject`, `subscribe`, and `query`
   calls immediately return `MEV_CLOSED`, `log` becomes a no-op, `now_ns` keeps
   working, and the runner waits for any already-admitted host callback to
   finish.
3. The runner calls `mev_destroy(m)`.

A single supervisor timer of approximately **2 seconds** covers the outstanding
`mev_on_record` call, admitted host calls, and `mev_destroy` (and begins during
`mev_create` if a stop arrives early). If the timer expires before `mev_destroy`
is entered, the process exits without calling `mev_destroy`. If it expires
while `mev_destroy` is running, the process exits before `mev_destroy` returns.
Do not rely on a specific shutdown grace period: return promptly from
`mev_create`, `mev_on_record`, and `mev_destroy`, and persist durable state
asynchronously during normal operation.

## 6. Author Rules

Every module **must** obey the following rules:

1. **Keep `mev_on_record` fast and non-blocking.** `mev_on_record` runs on the
   runner's single feed thread, which also drains all rings and refreshes the
   runner's heartbeat. Blocking or heavy work in `mev_on_record` causes ring
   overruns (`LOSS`), delays `CAUGHT_UP`, and if stalled beyond 2 seconds causes
   a watchdog detach (`detach_watchdog`). Offload I/O, network calls, and heavy
   computation to module-owned worker threads.
2. **Copy `payload` if needed after return.** `payload` is borrowed only for the
   duration of `mev_on_record`.
3. **Join all module threads in `mev_destroy`.** Every thread created by the
   module must be signalled to stop and joined before `mev_destroy` returns.
   Any stray host call after host close safely returns `MEV_CLOSED` without
   touching shared memory.
4. **Never unwind or `longjmp` across the ABI boundary.** Do not let C++
   exceptions, Rust panics, or `longjmp` cross `mev_abi_version`,
   `mev_module_info`, `mev_create`, `mev_on_record`, or `mev_destroy`.
5. **Do not install signal handlers or mutate process-wide state.** The runner
   owns `SIGTERM` and `SIGINT` (and process exit). Do not install or alter
   signal dispositions, call `exit`/`_exit`, change the working directory, alter
   `umask`, or mutate process-wide resource limits or CPU affinity of the
   runner's threads.
6. **Allocators and thread-local storage (TLS).** Because the runner never
   calls `dlclose`, module code, static data, custom allocators, and TLS
   destructors remain mapped for the life of the process. Never rely on
   `dlclose` / shared-library destructors (`__attribute__((destructor))`) to
   flush state; perform cleanup in `mev_destroy` and durable persistence on
   your own threads during operation.
7. **Follow forward-compatibility rules on feed records.** Always ignore
   unknown `kind` values, ignore unknown flag bits, skip unknown `TX_COMMIT`
   extension sections, and ignore payload bytes past the layout your module
   knows ([feed-format.md](feed-format.md#12-forward-compatibility-rules)).

## 7. Runner Confinement and Verification

Before loading any module or creating threads, `mev-runner`:

- Refuses to run if its real, effective, or saved UID is `0` (exits with `64`).
- Calls `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` so neither the runner nor the
  module can gain privileges via `execve` (exits with `64` on failure).
- Logs a warning on attach if the validator socket peer UID matches the
  runner's own UID (production deployments should use a dedicated unprivileged
  user; see [`docs/mev/mev-runner.service`](mev-runner.service)).
- When `--module-sha256 <64-hex>` is supplied, opens the module file once
  (`O_NONBLOCK`, regular file check), hashes that descriptor, and loads it via
  `/proc/self/fd/<fd>` (preventing path-swap TOCTOU races; note that `$ORIGIN`
  in `RUNPATH` does not resolve to the module's directory under `/proc/self/fd`
  and dependent shared libraries are not covered by the digest).

Runner exit codes:

| Exit code | Meaning |
| ---: | --- |
| `0` | Clean shutdown (`SIGTERM`/`SIGINT` or `--help`). |
| `2` | Session detached, validator unreachable, transient `Reject` (codes 2–5), or host resource limit. |
| `3` | Protocol/version mismatch (`Reject` code 1), malformed frame/layout, or region above `--max-*` limits. |
| `4` | Module load failure, `--module-sha256` mismatch, ABI version mismatch, missing required symbol, or `mev_create` returned `NULL`. |
| `64` | Invalid CLI options, disallowed `--cpu`, running as root, or `PR_SET_NO_NEW_PRIVS` failed. |

## 8. Rust SDK (`mev-api`)

Rust module authors may depend directly on `mev-api` (edition 2024; zero
validator crate dependencies — its only runtime dependencies are `bytemuck` and
`libc`). It provides:

- `mev_api::abi::{MevModule, Host, Config, Record}` (including
  `Host::capabilities()` and `Host::inject_enabled()`) and the
  `declare_mev_module!` / `declare_mev_module_info!` macros (which catch panics
  at the FFI boundary, aborting on a panic inside `on_record` rather than
  unwinding into C).
- `Record::parse()` / `FeedRecord::parse()` implementing the forward-compatible
  feed rules.
- `BankTree` and `AccountVersions` helpers for tracking forks and account
  versions.
- `mev-placeholder-module` as a complete worked example, including loss
  recovery and optional pool-cache persistence.
