<p align="center">
  <img src="docs/assets/rino.svg" alt="Rino icon, an angular rhino head" width="128">
</p>

# rino-jito v4.5.2

**Rino Jito is a Solana validator based on Jito-Solana `v4.5.2-jito`.**
Its optional MEV feed lets operators run a strategy in a separate process and
replace it without restarting the validator.

[Installation guide](INSTALL.md) · [Release notes](RELEASE_NOTES.md) · [Operator guide](docs/mev/OPERATOR.md) · [Rino overview](https://github.com/RetsinaSoftware)

Choose this fork or [rino-agave](https://github.com/RetsinaSoftware/rino-agave).
The validator works without the runner, and the feed is off by default.

> **Optional runner and Retsina MEV module.** Build and install this validator
> by hand with [INSTALL.md](INSTALL.md). Before its restart, for a validator that
> runs as a systemd service under a non-root user, one command in the
> [installation guide of `mev-runner`](https://github.com/RetsinaSoftware/mev-runner/blob/main/INSTALL.md)
> builds the runner and installs the proprietary module from the first-install
> archive, with no separate download. The installer never edits or restarts
> the validator. In
> [step 3](INSTALL.md#3-retsina-mev-module-optional) of this repository's guide
> you save and remove `--bam-url` and `--bam-direct` if present, add
> `--mev-socket`, `--mev-runner-uid`, `--mev-inject` and the loopback RPC
> options and restart the validator yourself, once. The feed and BAM exclude
> each other. Stage 1 is feed only and sends nothing. The optional stage 2,
> [Active execution](https://github.com/RetsinaSoftware/mev-runner/blob/main/INSTALL.md#active-execution),
> gives the module a dedicated funded wallet and turns on sending, which can
> spend real funds. Prepare a backup first and hand voting over only after
> the checks.

| | |
| --- | --- |
| Release | `v4.5.2` |
| Upstream base | `v4.5.2-jito`, commit `e3e2d5da83eae4c4f75c1766739006b7e307cf8d` |
| Rust toolchain | `1.99.1`, pinned in `rust-toolchain.toml` |
| Control protocol (validator and runner) | `1.6` |
| Module ABI supported by `mev-runner` | `1.2` |
| ABI of Retsina MEV module `v1.0.1` | `1.1` |
| Compatible standalone runner | [`mev-runner` `v1.0.0`](https://github.com/RetsinaSoftware/mev-runner/releases/tag/v1.0.0) |
| Supported target | 64-bit little-endian Linux with glibc |

## Build

This release is source only. Install Rust with [rustup](https://rustup.rs) and
the build packages. `./cargo` selects the pinned toolchain.

On Ubuntu

```bash
sudo apt-get update
sudo apt-get install libssl-dev libudev-dev pkg-config zlib1g-dev llvm clang cmake make libprotobuf-dev protobuf-compiler libclang-dev
```

On Fedora

```bash
sudo dnf install openssl-devel systemd-devel pkg-config zlib-devel llvm clang cmake make protobuf-devel protobuf-compiler perl-core clang-devel
```

Then build the validator.

```bash
./cargo build --release --locked -p agave-validator
```

[INSTALL.md](INSTALL.md) continues from here to an installed validator.

## MEV feed and BAM

- The feed is off by default. Without any `--mev-*` option BAM works as in
  `v4.5.2-jito`.
- A validator runs the feed or BAM. Startup fails with both, and `setBamUrl`
  with a URL is refused while the feed is configured.
- With the feed on, `mev-runner` loads one module, a shared library. No
  strategy module is in this tree. The Retsina MEV module is a proprietary
  binary, released separately as
  [retsina-mev-module `v1.0.1`](https://github.com/RetsinaSoftware/retsina-mev-module/releases/tag/v1.0.1).
  Later updates are listed under
  [module releases](https://github.com/RetsinaSoftware/retsina-mev-module/releases).
  The license of this repository does not cover it.
- The runner source is in this tree under
  [`mev-runner`](https://github.com/RetsinaSoftware/rino-jito/tree/v4.5.2/mev-runner).
  The standalone [mev-runner](https://github.com/RetsinaSoftware/mev-runner)
  has a version of its own and works with both forks.
- The runner and the validator need the same control protocol major. The
  runner loads a module with its own ABI major and an ABI minor that is not
  higher.

## Documentation

| Document | For |
| --- | --- |
| [INSTALL.md](INSTALL.md) | building and installing this release |
| [mev-runner INSTALL.md](https://github.com/RetsinaSoftware/mev-runner/blob/main/INSTALL.md) | the runner and the Retsina MEV module on an installed validator |
| [RELEASE_NOTES.md](RELEASE_NOTES.md) | what this release contains |
| [docs/mev/OPERATOR.md](docs/mev/OPERATOR.md) | running the feed and the runner, with all options |
| [docs/mev/METRICS.md](docs/mev/METRICS.md) | metrics, log lines and budgets |
| [docs/mev/DESIGN.md](docs/mev/DESIGN.md) | overview of the design |
| [docs/mev/module-abi.md](docs/mev/module-abi.md) | the C ABI of a module (normative) |
| [docs/mev/feed-format.md](docs/mev/feed-format.md) | the wire format of the feed (normative) |
| [docs/mev/examples/](docs/mev/examples/README.md) | a minimal module in C |
| [docs/mev/UPSTREAM_MERGE_CHECKLIST.md](docs/mev/UPSTREAM_MERGE_CHECKLIST.md) | compatibility checklist |

## What differs from the upstream repository

- This repository holds one snapshot per release, without commit history.
- Upstream CI and release automation is not included (`.github/`,
  `.buildkite/`, `.mergify.yml`, `.codecov.yml`, `RELEASE.md`).
- `README.md`, `INSTALL.md` and `RELEASE_NOTES.md` are written for this release.
- The two protobuf submodules are included as plain files at the commits that
  this tree pins, so a source archive builds as it is.

| Path | Origin | Commit |
| --- | --- | --- |
| `jito-protos/bam-protos` | https://github.com/jito-labs/bam-protos.git | `642c49ae6da23dcbc6c0c621288d4479799a8910` |
| `jito-protos/protos` | https://github.com/jito-labs/mev-protos.git | `46ead86a13a55a0ef2c139db96a8ee93bf7505e3` |

Everything else under upstream paths is the upstream file, or the upstream file
with the hooks that the compatibility checklist describes.

## Security

Load only a module you trust. It sees the whole subscribed feed, including
transactions executed as leader before the block is public, and can reach
whatever the runner's user can. Run the runner as its own user, as
[OPERATOR.md](docs/mev/OPERATOR.md#users-and-socket) describes.

## License

Apache-2.0, as upstream. See [LICENSE](LICENSE). Files that came from other
projects keep their own notices.
