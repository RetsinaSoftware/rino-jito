# Installing rino-jito v4.5.2

This release is source only. Build it on the kind of host that will run it.

## 1. Build

Install Rust from [rustup](https://rustup.rs) and the build packages of the
[README](README.md#build). The target is 64-bit little-endian Linux with glibc.

```bash
git clone --depth 1 --branch v4.5.2 https://github.com/RetsinaSoftware/rino-jito.git &&
    cd rino-jito &&
    ./cargo build --release --locked -p agave-validator &&
    target/release/agave-validator --version
```

The version is `4.5.2`.

## 2. Install and restart

This step is for the operator of an existing validator. Install
`target/release/agave-validator` in place of your validator binary, the way
you do for `v4.5.2-jito`, with your existing arguments. Set `VALIDATOR_BIN` to
its path. For XDP in copy mode, the default, grant these capabilities to the
installed file.

```bash
sudo setcap 'cap_net_admin,cap_net_raw+eip' "${VALIDATOR_BIN:?set it to the installed agave-validator}"
```

With `--no-xdp` skip this command. With `--xdp-zero-copy` replace
`cap_net_admin,cap_net_raw+eip` with
`cap_net_admin,cap_net_raw,cap_bpf,cap_perfmon+eip`. A procedure with a backup
and the rollback are in
[section 5 of OPTIONS.md](https://github.com/RetsinaSoftware/mev-runner/blob/main/OPTIONS.md#5-install-the-validator-and-restart-it).

Restart the validator in a restart window by your own procedure. With no
`--mev-*` option it is meant to run as upstream does, BAM included.

## 3. Retsina MEV module (optional)

Continue with the
[installation guide of `mev-runner`](https://github.com/RetsinaSoftware/mev-runner/blob/main/INSTALL.md).
It turns the feed on, so the validator then runs without BAM. All options are
in [OPERATOR.md](docs/mev/OPERATOR.md#validator-options).
