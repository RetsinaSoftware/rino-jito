# Installing rino-jito v4.5.2

This release is source only. Build it on the kind of host that will run it.

## One command

This is for the operator of an existing validator. Review
[the script](install.py) first. Then run this as your normal user in a
terminal, in an empty private directory, since the download overwrites any
`install.py` there.

```bash
curl -fsSLO https://raw.githubusercontent.com/RetsinaSoftware/rino-jito/main/install.py && python3 install.py
```

It builds this release from the pinned commit and asks for the path of the
`agave-validator` to replace and for the XDP mode, which must match your
startup flags as in step 2. It shows both checksums and waits for a typed
confirmation before it uses `sudo`. Nothing is stopped or restarted. The new
binary runs from the next start of the validator, an automatic one included.

A dry run is optional. It builds and verifies the release without `sudo` or
replacing a binary. The downloaded script and Rust caches remain.

```bash
curl -fsSLO https://raw.githubusercontent.com/RetsinaSoftware/rino-jito/main/install.py && python3 install.py --dry-run
```

After a dry run, install with `python3 install.py` on the downloaded file. It
builds again.

You need

- x86-64-v2 Linux with glibc and Python 3.10 or newer
- `curl`, `git`, `rustup` and the build packages of [step 1](#1-build)
- `sudo` and the `setcap` and `getcap` tools (`libcap2-bin` on Debian and Ubuntu)
- space for a release build in `TMPDIR`, on a filesystem that allows
  executables

The binary to replace must be a readable regular executable. Give its real
path, with no symlink on the way. Every directory from `/` down to it must be
owned by root and not writable by group or others. For any other layout, such
as `active_release` under a home directory, use the manual steps below.

The old binary stays next to the new one as `agave-validator.previous`. To
roll back, run the exact rollback command printed by the installer and
restart. For the example below, set `VALIDATOR_BIN` to the absolute path of
the installed binary.

```bash
sudo mv -T "${VALIDATOR_BIN:?set it to the installed agave-validator}.previous" "$VALIDATOR_BIN"
```

Keep the backup while you may need it. Move it aside when that is safe and
before the next upgrade, because the script refuses to run when it exists. If
an install was interrupted, look for `agave-validator.previous` and a
`.agave-validator.stage.*` directory next to the binary before you retry.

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
