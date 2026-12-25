# Compatibility checklist

What this release is compatible with, what a build of it must keep true, and
what to check before you rely on it. The baseline is Jito-Solana
`v4.5.2-jito`.

Related documentation: [OPERATOR.md](OPERATOR.md), [METRICS.md](METRICS.md),
[module-abi.md](module-abi.md), [feed-format.md](feed-format.md).

## 1. Versions of this release

| | |
| --- | --- |
| Upstream base | `v4.5.2-jito`, commit `e3e2d5da83eae4c4f75c1766739006b7e307cf8d` |
| Workspace version | `4.5.2` |
| Rust toolchain | `1.99.1` |
| Control protocol (validator and runner) | `1.6` |
| Module ABI (runner and module) | `1.2` |

- A runner and a validator need the same control protocol major. The session
  runs at the lower of the two minors.
- A runner loads a module whose ABI major equals its own and whose ABI minor is
  not higher.

## 2. Invariants

1. **Flag off means upstream.** Started without `--mev-socket` and
   `--mev-inject`, the validator behaves as the upstream tag does, apart from
   one atomic load at each hook.
2. **Hooks only.** A change to an upstream file is an addition or a minimal
   call of a hook. All other code is in the `mev-*` crates, `runtime/src/mev*`,
   `core/src/mev/` and `validator/src/commands/run/args/mev_config.rs`.
3. **No host-specific defaults.** No CPU-model build flags and no defaults
   tuned for one host.

## 3. Assumptions about the upstream validator

The feed relies on these. They are re-checked on every move to a new upstream
tag.

| # | Assumption | If it broke |
| --- | --- | --- |
| 1 | No two standalone stores of one key run at the same time in one bank. | Records of one key in one bank out of order. |
| 2 | The MEV host is installed before validator threads publish, and removed during an orderly shutdown within its deadlines. | A validator exit that hangs. |
| 3 | Bank lifecycle: created, frozen, rooted, dead and discarded are each reported once per bank. | A module's view of the bank tree goes wrong. |
| 4 | The table of `TransactionError` codes matches upstream, in declaration order. | Wrong or missing `err_code` in `TX_COMMIT`. |
| 5 | Every path that commits transactions or saves accounts passes through the hooks: banking, bundles, inject, the unified scheduler, replay. | Missing `TX_COMMIT` records, or a wrong index or origin. |
| 6 | MEV and BAM exclude each other: at startup, in `setBamUrl`, in BAM discovery, at attach and in `mevInject`. | MEV and BAM active together. |
| 7 | An injected transaction is never rescheduled across a slot handover, and shares the bundle account locks with the rest of the validator. | An injected transaction in the wrong slot, or racing a bundle. |
| 8 | Completed data sets are read for the feed only while a session asks for deshredded transactions. | Needless blockstore reads, or missing deshred records. |

## 4. Checks for a build

Run from the root of the validator tree.

- [ ] It builds with the lock file:
  `./cargo build --release --locked -p agave-validator -p mev-runner -p mev-placeholder-module`
- [ ] The tests of the MEV crates pass:
  `./cargo test --locked -p mev-api -p mev-host -p mev-runner -p mev-pool-cache -p mev-placeholder-module -p mev-feed-recorder -p mev-feed-replay -p mev-feed-file -p mev-snapshot-fill`
- [ ] The validator-side tests pass:
  - `./cargo test --locked -p solana-runtime mev`
  - `./cargo test --locked -p agave-validator --lib mev`
  - `./cargo test --locked -p solana-accounts-db load_without_caching`
- [ ] The header `mev-api/include/mev_module.h` compiles as C11 and as C++11
  with `-Wall -Wextra -Werror -pedantic`.
- [ ] `docs/mev/examples/minimal_module.c` compiles with `cc` alone.

## 5. Checks for an operator

- [ ] **Flag off.** Start the validator without any `--mev-*` option and
  confirm it runs as before, with `--bam-url` if you use BAM.
- [ ] **One of MEV and BAM.** A validator that gets `--mev-socket` has no BAM
  configuration.
- [ ] **Versions.** The runner and the validator are from the same release, or
  have the same control protocol major. The module's ABI major equals the
  runner's and its minor is not higher.
- [ ] **Module digest.** The module's SHA-256 equals the one its publisher
  states, and the runner is started with `--module-sha256`.
- [ ] **Separate user.** The runner has its own user, named to the validator
  with `--mev-runner-uid`.
- [ ] **Memory.** The feed's region fits: see
  [Memory of the rings](OPERATOR.md#memory-of-the-rings).
- [ ] **Inject and gate** stay off (`--mev-inject` absent) until the feed alone
  has run as you expect.
