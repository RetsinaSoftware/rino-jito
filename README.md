<p align="center">
  <img src="docs/assets/rino.svg" alt="Rino icon, an angular rhino head" width="128">
</p>

# rino-jito v4.5.2

**Rino Jito is a Solana validator based on Jito-Solana `v4.5.2-jito`.**
Its optional MEV feed lets operators run a strategy in a separate process and
replace it without restarting the validator.

[Installation guide](INSTALL.md) · [Release notes](RELEASE_NOTES.md) · [Operator guide](docs/mev/OPERATOR.md)

> **First install with the Retsina MEV module.** Follow the
> [installation guide of `mev-runner`](https://github.com/RetsinaSoftware/mev-runner/blob/main/INSTALL.md).
> The archive it uses is an asset of the
> [`mev-runner` `v1.0.0` release](https://github.com/RetsinaSoftware/mev-runner/releases/tag/v1.0.0).
> That setup uses the feed, so it does not run BAM.

- **Build from source.** This release includes the validator and `mev-runner`
  source. Build both locally if you plan to use the feed. No compiled validator
  or runner is distributed.
- **Choose the feed or BAM.** The MEV feed is off by default. Leave the
  `--mev-*` flags unset to use BAM. The two modes are mutually exclusive.
- **Connect a module.** With the feed enabled, `mev-runner` loads your shared
  library and reads subscribed records from shared memory. Enable
  `--mev-inject` separately to let the module submit pre-signed transactions.
  No strategy module is in this tree.

| | |
| --- | --- |
| Release | `v4.5.2` |
| Upstream base | `v4.5.2-jito`, commit `e3e2d5da83eae4c4f75c1766739006b7e307cf8d` |
| Workspace version | `4.5.2` |
| Rust toolchain | `1.99.1`, pinned in `rust-toolchain.toml` |
| Control protocol (validator and runner) | `1.6` |
| Module ABI (runner and module) | `1.2` |
| Compatible standalone runner | [`mev-runner` `v1.0.0`](https://github.com/RetsinaSoftware/mev-runner/releases/tag/v1.0.0) |
| Supported target | 64-bit little-endian Linux with glibc |

## Build

Install Rust with [rustup](https://rustup.rs); `./cargo` selects the pinned
toolchain. Then the build packages.

On Ubuntu:

```bash
sudo apt-get update
sudo apt-get install libssl-dev libudev-dev pkg-config zlib1g-dev llvm clang cmake make libprotobuf-dev protobuf-compiler libclang-dev
```

On Fedora:

```bash
sudo dnf install openssl-devel systemd-devel pkg-config zlib-devel llvm clang cmake make protobuf-devel protobuf-compiler perl-core clang-devel
```

Build the validator:

```bash
./cargo build --release --locked -p agave-validator
```

That is all a validator needs. For a host that will run the feed, also build
the runner, and the example module if you want one to try it with:

```bash
./cargo build --release --locked -p mev-runner -p mev-placeholder-module
```

[INSTALL.md](INSTALL.md) has the whole procedure: getting the source, checking
it, installing, and turning the feed on.

## Documentation

| Document | For |
| --- | --- |
| [INSTALL.md](INSTALL.md) | building, verifying and installing this release |
| [RELEASE_NOTES.md](RELEASE_NOTES.md) | what this release contains |
| [docs/mev/OPERATOR.md](docs/mev/OPERATOR.md) | running the feed and the runner; all options |
| [docs/mev/METRICS.md](docs/mev/METRICS.md) | metrics, log lines and budgets |
| [docs/mev/DESIGN.md](docs/mev/DESIGN.md) | overview of the design |
| [docs/mev/module-abi.md](docs/mev/module-abi.md) | the C ABI of a module (normative) |
| [docs/mev/feed-format.md](docs/mev/feed-format.md) | the wire format of the feed (normative) |
| [docs/mev/examples/](docs/mev/examples/README.md) | a minimal module in C |
| [docs/mev/UPSTREAM_MERGE_CHECKLIST.md](docs/mev/UPSTREAM_MERGE_CHECKLIST.md) | compatibility checklist |

## MEV and BAM exclude each other

A validator runs the MEV feed or BAM, not both.

- Startup fails if `--mev-socket` or `--mev-inject` is given together with a
  BAM URL.
- While the feed is configured, `setBamUrl` with a URL is refused. Clearing the
  BAM URL is allowed.
- Without any `--mev-*` option BAM works as in `v4.5.2-jito`.

## Compatibility

- **Runner and validator** must have the same control protocol major. A session
  runs at the lower of the two minors. This release speaks
  `1.6`.
- **Module and runner.** The runner loads a module whose ABI major equals its
  own and whose ABI minor is not higher. This release has ABI
  `1.2`.
- **Standalone runner.** Everything needed is in this tree, the runner
  included. The runner source on its own is released as
  [`mev-runner` `v1.0.0`](https://github.com/RetsinaSoftware/mev-runner/releases/tag/v1.0.0).
  It speaks control protocol `1.6` and works with this validator. You can
  use it in place of the runner built from this tree.
- **Modules.** No module is in this tree but the example
  `mev-placeholder-module`, which counts and mirrors records. The Retsina MEV
  module is a proprietary binary, released separately as
  [retsina-mev-module `v1.0.0`](https://github.com/RetsinaSoftware/retsina-mev-module/releases/tag/v1.0.0)
  and inside the first-install archive of `mev-runner` `v1.0.0`. The license
  of this repository does not cover it.

## What differs from the upstream repository

- This repository holds one snapshot per release, without commit history.
- Upstream CI and release automation is not included (`.github/`,
  `.buildkite/`, `.mergify.yml`, `.codecov.yml`, `RELEASE.md`).
- `README.md`, `INSTALL.md` and `RELEASE_NOTES.md` are written for this release.
- The two protobuf submodules are included as plain files at the commits that
  this tree pins, so a source archive builds as it is:

| Path | Origin | Commit |
| --- | --- | --- |
| `jito-protos/bam-protos` | https://github.com/jito-labs/bam-protos.git | `642c49ae6da23dcbc6c0c621288d4479799a8910` |
| `jito-protos/protos` | https://github.com/jito-labs/mev-protos.git | `46ead86a13a55a0ef2c139db96a8ee93bf7505e3` |

Everything else under upstream paths is the upstream file, or the upstream file
with the hooks that the compatibility checklist describes.

## Security

Load only a module you trust. It sees the whole subscribed feed, including
transactions executed as leader before the block is public, and can reach
whatever the runner's user can. Pin the module with `--module-sha256`, and run
the runner as its own user: see
[OPERATOR.md](docs/mev/OPERATOR.md#users-and-socket).

## License

Apache-2.0, as upstream: see [LICENSE](LICENSE). Files that came from other
projects keep their own notices.
