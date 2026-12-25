# Out-of-process MEV module: design overview

This is a short public overview. The normative references are
[module-abi.md](module-abi.md) for the module's C ABI and
[feed-format.md](feed-format.md) for the wire format. Operation is in
[OPERATOR.md](OPERATOR.md), measurements and budgets in
[METRICS.md](METRICS.md).

Versions of this release: control protocol `1.6`, module ABI
`1.2`, on Jito-Solana `v4.5.2-jito`.

## 1. Objective

Run a strategy module in its own process, so that it can be updated without
touching the validator. The validator keeps thin hooks behind a flag: it
publishes what the module needs over shared memory and accepts transactions
back for the block it is building.

Design priorities, in this order. They are goals of the design, not measured
guarantees; [METRICS.md](METRICS.md) has what was measured.

1. Protect the validator: bound what the feed may cost it, and keep its
   progress independent of the runner and the module.
2. Latency of the feed and of the reply paths.
3. A small difference from upstream, so that rebasing onto a new upstream tag
   stays cheap.

## 2. Process model

```
 validator process                                   runner process (own unit, ideally own user)
 ┌────────────────────────────────────────┐          ┌─────────────────────────────┐
 │ commit threads ──► feed rings  (V)     │ ───────► │ feed thread                 │
 │ mevStatus ──────► ring 0       (V)     │          │   └─► module .so on_record  │
 │ mevInject ◄────── inject ring  (R)     │ ◄─────── │ module: host.inject()       │
 │ mevQuery  ◄────── query req    (R)     │ ◄─────── │ module: host.query()        │
 │ mevSession: socket, watchdog, retire   │ ◄─sock─► │ control: hello, subscribe   │
 └────────────────────────────────────────┘          └─────────────────────────────┘
   V = memory the validator writes, R = memory the runner writes
```

- The validator is the server. `--mev-socket PATH` turns the feature on.
  Without it nothing is created, and every hook is one relaxed atomic load and
  a branch.
- The runner is an independent process, not a child of the validator. It
  attaches, and exits with a non-zero status on detach; its supervisor starts
  it again. To update the module, replace the `.so` and restart the runner.
- One session at a time. A new attach replaces the current one.
- A fault of a session ends that session and nothing else. The session
  services stay up and accept the next attach.

## 3. What protects the validator

- **No panics by construction.** The validator-side code is written to have no
  panic reachable from what the peer writes: a failure is meant to end in
  "drop the record" or "detach the session".
- **Sealed shared memory.** Two `memfd` regions, split by who writes. The
  runner maps the validator's region read-only and cannot shrink or grow
  either. The validator never reads back what it wrote to shared memory, and
  it checks every value the peer wrote against private state on each read.
- **Budgets.** The time validator threads spend on the feed, the wakes they
  pay for, and the memory of retired sessions are limited. A runner that
  exceeds a budget is detached: see
  [METRICS.md](METRICS.md#service-windows-the-validators-default-tap-share-budget).
- **Liveness.** The runner's feed thread advances a heartbeat. A watchdog
  detaches a runner whose heartbeat stops, or whose socket closes.
- **Admission.** Only the uid in `--mev-runner-uid` is accepted, and attaches
  are rate limited.

## 4. Attach

1. The runner connects to the socket. The validator checks the peer's uid.
2. The runner sends `Hello` with its control protocol version. The major must
   match; the session runs at the lower of the two minors.
3. The validator replies `Welcome` with the layout, the limits and both memory
   regions, or `Reject` with a code. A rejected attach leaves the current
   session untouched.
4. The runner maps the regions, validates them and reports ready. The
   validator then swaps the session and tells the previous runner `Detach`.

Afterwards the socket carries only cold-path frames: `Subscribe` and `Goodbye`
from the runner, `Detach` from the validator.

## 5. Feed

Each publishing thread of the validator owns a ring with one producer and one
consumer. A record is cut to the limits the operator set. A validator thread
never waits for the runner: if a ring has no room the record is lost, and the
module is told of the gap with a `LOSS` record.

The records: committed transactions with the accounts they stored
(`TX_COMMIT`), account stores outside transactions, bank status, bank
lifecycle (created, frozen, rooted, dead, discarded), inject results,
subscription acknowledgements, query replies, and on request early deshredded
transactions. `TX_COMMIT` means "committed to this bank" and nothing more: the
lifecycle records say what became of the bank.

A module receives only what it subscribed to, by account and by owning program.
The layouts are in [feed-format.md](feed-format.md).

## 6. Inject and market gate

Both are off unless the validator runs with `--mev-inject`.

- The module hands in pre-signed transactions for the validator's own leader
  slots. The validator holds no module keys, verifies every signature, and
  applies limits per slot that survive a re-attach.
- An injected transaction is recorded in the target bank or fails cleanly with
  a result record. It is never carried over into another slot.
- The market gate can hold back matching transactions for a bounded time while
  the module decides. Hard limits on every wait are enforced at startup and at
  run time. See "Bounded market gate" in [OPERATOR.md](OPERATOR.md).

## 7. MEV and BAM exclude each other

- **Startup.** Any MEV option together with a BAM URL fails startup with one
  error that names both. A validator without MEV options runs BAM as upstream.
- **Run time.** While MEV is configured, `setBamUrl` with a URL is refused;
  clearing the URL is allowed. No runner is attached while a BAM URL is set.
- **Embedded validators.** The exclusion is enforced for the command-line
  validator, the admin RPC and BAM discovery. A program that embeds the
  validator library and opens a BAM session itself must not combine it with
  MEV.

## 8. Module ABI and runner

- A module is a shared library with four entry points: `mev_abi_version`,
  `mev_create`, `mev_on_record` and `mev_destroy`. It needs only the C header
  `mev-api/include/mev_module.h`.
- The runner loads a module whose ABI major equals its own and whose minor is
  not higher. `MevHost` grows only at its end.
- The runner refuses to run as root, sets `PR_SET_NO_NEW_PRIVS` before it loads
  the module, and loads only the file with the digest in `--module-sha256` when
  one is given.
- Runner and module share one address space. The process boundary between the
  runner and the validator is the isolation, not anything inside the runner.

## 9. Not in scope

Simulation inside the validator. Atomic, all-or-nothing groups of injected
transactions. Two sessions at once. Starting the runner from the validator.
Injection on a validator configured for BAM.

## 10. References in the source

Comments in the source cite numbered sections of the full design document
("design 30", "section 26.5"). That document is not published; this overview
replaces it. The numbers that occur most often:

| Number | Topic | Described in |
| --- | --- | --- |
| 3 | process model, memory regions, attach | sections 2 to 4 above |
| 4 | shared memory, rings, park and wake, budgets | [METRICS.md](METRICS.md) |
| 5 | feed records, subscription, queries | [feed-format.md](feed-format.md) |
| 6 | inject path | section 6 above, [feed-format.md](feed-format.md) |
| 7, 28 | module ABI, runner, confinement | [module-abi.md](module-abi.md), [OPERATOR.md](OPERATOR.md) |
| 26.5 | tap-share budget and service windows | [METRICS.md](METRICS.md) |
| 29 | feed memory on hosts with several NUMA nodes | [METRICS.md](METRICS.md#feed-memory-policy) |
| 30 | MEV and BAM exclude each other | section 7 above |
| 36, 37 | pool cache file and module start | [OPERATOR.md](OPERATOR.md#pool-cache-file) |

Benchmark help texts and test names also carry labels such as `WP1` or `T5`.
They are the historical names of the benchmark and test fixtures of this
project, kept because scripts and results refer to them; they mean nothing
else.
