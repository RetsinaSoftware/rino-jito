# rino-jito v4.5.1

Source release. Based on Jito-Solana `v4.5.1-jito`
(commit `b88353afd8a41000e634e486c06f7c733fa4a266`), workspace version `4.5.1`.

## What it adds to the upstream validator

All of it is off unless the validator is started with `--mev-socket`.

- **Feed over shared memory.** Committed transactions with the accounts they
  stored, account stores outside transactions, bank status and bank lifecycle,
  for the accounts and programs a module subscribes to.
- **`mev-runner`**, a separate process that attaches to the feed and passes the
  records to one module, a shared library with a C ABI. The validator treats
  the runner and the module as untrusted: the design is that a slow or failing
  module loses its session and the validator carries on.
- **Account queries** from the module, answered on a thread of their own.
- **Own-leader transaction injection** with `--mev-inject`: pre-signed
  transactions from the module, with per-slot limits. The validator holds no
  module keys and signs nothing.
- **Bounded market gate** with `--mev-gate-*`, changed at run time with
  `agave-validator set-mev-gate` and read with `get-mev-gate`.
- **Early deshredded transactions**, per subscription.
- **Admin RPC** `mevStatus` and `mevDetach`.
- **Tools**: `mev-placeholder-module` (example module), `mev-feed-recorder` and
  `mev-feed-replay`, `mev-snapshot-fill`, `mev-bench`.

## Compatibility

| | |
| --- | --- |
| Control protocol | `1.6` |
| Module ABI | `1.2` |
| Rust toolchain | `1.99.1` |
| Target for the feed | 64-bit little-endian Linux with glibc |

- **MEV and BAM exclude each other.** A validator with any `--mev-*` option
  refuses a BAM URL at startup and through `setBamUrl`. Without `--mev-*`
  options BAM works as upstream.
- A runner and a validator need the same control protocol major; a module and
  a runner the same ABI major, with the module's minor not higher.

## Build and install

```bash
./cargo build --release --locked -p agave-validator
```

The runner and the example module are optional
(`-p mev-runner -p mev-placeholder-module`). See [INSTALL.md](INSTALL.md). Operation is described in
[docs/mev/OPERATOR.md](docs/mev/OPERATOR.md).

## This repository

- One snapshot per release, without commit history.
- No compiled validator or runner is published here. The runner's source is
  part of this tree.
- The compiled Solana programs and test fixtures that upstream keeps in its
  tree are retained unchanged.
- Upstream CI and release automation is left out, and the protobuf submodules
  are included as plain files: see the [README](README.md#what-differs-from-the-upstream-repository).

## Upstream changes

For what `v4.5.1-jito` itself changed, see [CHANGELOG.md](CHANGELOG.md)
and the upstream release.
