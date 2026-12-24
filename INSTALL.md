# Installing rino-jito v4.5.1

This release is source only. You build the validator yourself, on the kind of
host that will run it.

## 1. Requirements

- 64-bit little-endian Linux with glibc. The MEV feed is not available on
  other targets; there the `--mev-*` options fail with a clear message.
- Rust through [rustup](https://rustup.rs). The toolchain `1.99.1` is
  pinned in `rust-toolchain.toml` and installed on first use.
- The build packages listed in the [README](README.md#build).
- For the feed: by default at least 1 GiB of memory for its shared region. See
  [Memory of the rings](docs/mev/OPERATOR.md#memory-of-the-rings).

## 2. Get the source

Take the tag `v4.5.1`, as a clone or as the source archive of the release:

```bash
git clone --depth 1 --branch v4.5.1 https://github.com/RetsinaSoftware/rino-jito.git
cd rino-jito
```

No `git submodule` step is needed: the protobuf definitions are part of the
tree.

## 3. Build

```bash
./cargo build --release --locked -p agave-validator
```

- `--locked` uses exactly the dependency versions of `Cargo.lock`. Cargo
  downloads them on the first build.
- Other upstream programs build as upstream, for example
  `./cargo build --release --locked -p solana-cli`.

Optional, only for a host that will run the feed:

```bash
./cargo build --release --locked -p mev-runner -p mev-placeholder-module
```

`mev-placeholder-module` is the example module; it counts and mirrors records
and is not a strategy.

## 4. Verify

```bash
target/release/agave-validator --version
sha256sum target/release/agave-validator
```

The version is `4.5.1`. Record the digest. If you built the
runner and the example module:

```bash
target/release/mev-runner --help
sha256sum target/release/mev-runner target/release/libmev_placeholder_module.so
```

The digest of a module is what you later pass to the runner as
`--module-sha256`.

## 5. Install the validator

Install and start `target/release/agave-validator` the way you do for
`v4.5.1-jito`, with your existing arguments. With no `--mev-*` option it
is meant to run as upstream does, BAM included.

If you use XDP, grant the capabilities as upstream describes, with
`VALIDATOR_BIN` set to the path of the installed binary:

```bash
sudo setcap 'cap_net_admin,cap_net_raw+eip' "${VALIDATOR_BIN:?set it to the installed agave-validator}"
```

## 6. Turn the feed on (optional)

Everything here is off until you ask for it.

| Step | Option | Effect |
| --- | --- | --- |
| Feed | `--mev-socket PATH` | the validator accepts one runner and publishes the feed |
| Runner user | `--mev-runner-uid UID` | the only user whose runner is accepted |
| Inject | `--mev-inject` | accepts pre-signed transactions from the module on own leader slots |
| Market gate | `--mev-gate-*`, `set-mev-gate` | bounded wait and batch split; needs `--mev-inject` |

1. Remove `--bam-url` and any other BAM configuration. **MEV and BAM exclude
   each other**: the validator refuses to start with both, and refuses
   `setBamUrl` with a URL while the feed is configured.
2. Add `--mev-socket PATH`, and `--mev-runner-uid` for a runner under its own
   user. Restart the validator and wait for the log line
   `mev: accepting runners`.
3. Start `mev-runner` with the module and its digest:

   ```bash
   target/release/mev-runner --socket PATH \
       --module /path/to/module.so \
       --module-sha256 "${MODULE_SHA256:?set it to the reviewed digest}"
   ```

4. For production, run the runner as a service under a separate user:
   [Run it as a service](docs/mev/OPERATOR.md#run-it-as-a-service).

The full list of options, their defaults and limits is in
[docs/mev/OPERATOR.md](docs/mev/OPERATOR.md#validator-options).

## 7. Modules

- **Compatibility.** This runner has module ABI `1.2` and speaks
  control protocol `1.6`. It loads a module with the same ABI
  major and an ABI minor that is not higher.
- **A module you received as a binary** must be checked against the SHA-256
  that its publisher states, before it is installed and again by the runner
  with `--module-sha256`:
  [Install or replace a module](docs/mev/OPERATOR.md#install-or-replace-a-module).
- **Writing a module** needs only the C header
  [`mev-api/include/mev_module.h`](mev-api/include/mev_module.h): see
  [module-abi.md](docs/mev/module-abi.md) and the
  [example in C](docs/mev/examples/README.md).

## 8. Back out

Stop the runner, remove the `--mev-*` options and restart the validator. The
feed is then off. To leave this build altogether, install
the upstream release as you would for any other version change.
