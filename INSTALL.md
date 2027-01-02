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

**With the Retsina MEV module**, use a caught-up standby under its own
identity, with `--vote-account` set to the public key of your existing vote
account, while the primary stays the only voter. Do steps 2 and 3 while
the backup still runs. Step 3 has the only restart.

## 2. Install and restart

Install `target/release/agave-validator` in place of your validator binary,
the way you do for `v4.5.2-jito`, with your existing arguments. Set
`VALIDATOR_BIN` to its path. For XDP in copy mode, the default, grant these
capabilities to the installed file.

```bash
sudo setcap 'cap_net_admin,cap_net_raw+eip' "${VALIDATOR_BIN:?set it to the installed agave-validator}"
```

With `--no-xdp` skip this command. With `--xdp-zero-copy` replace
`cap_net_admin,cap_net_raw+eip` with
`cap_net_admin,cap_net_raw,cap_bpf,cap_perfmon+eip`. A procedure with a backup
and the rollback are in
[section 5 of OPTIONS.md](https://github.com/RetsinaSoftware/mev-runner/blob/main/OPTIONS.md#5-install-the-validator-and-restart-it).

Without the MEV module, restart the validator in a restart window by your
own procedure. With no `--mev-*` option it is meant to run as upstream
does, BAM included. With the MEV module, do not restart yet.

## 3. Retsina MEV module (optional)

If this host already runs Rino `v4.5.2` with the options of item 3 and
`mev-runner` is installed, change and restart nothing. Go straight to
[step 3 of the `mev-runner` guide](https://github.com/RetsinaSoftware/mev-runner/blob/main/INSTALL.md#3-verify-validator).

1. Run
   [the runner installer](https://github.com/RetsinaSoftware/mev-runner/blob/main/INSTALL.md#one-command)
   once before starting or restarting the validator. It needs the
   validator's unit with its `User=`, the ledger and every directory with
   validator keys. It creates the user `mev-runner`, `/run/mev` and the
   runner's files. Press Enter when it offers to start the runner, then
   return here. With `mev-runner` already installed, skip this item and
   never run it again.
2. Print the runner's user id.

   ```bash
   id -u mev-runner
   ```

3. Add these options to the validator's existing arguments, with that
   number in place of `RUNNER_UID`. Add only what is missing.

   ```text
   --mev-socket /run/mev/validator.sock --mev-runner-uid RUNNER_UID --mev-inject
   --full-rpc-api --private-rpc --rpc-bind-address 127.0.0.1 --rpc-port 8899
   ```

   - Save and remove `--bam-url` and `--bam-direct` if present, since the
     feed runs without BAM.
   - Keep `--vote-account` and every other argument, and add no
     `--mev-gate-*` option.
   - `--private-rpc` conflicts with `--public-rpc-address`. The RPC must
     stay on loopback and never be reachable from another host.
   - Optional limits go into this same edit, as in
     [Larger accounts](https://github.com/RetsinaSoftware/mev-runner/blob/main/OPTIONS.md#larger-accounts).
4. Run `sudo systemctl daemon-reload` if a unit file changed. Restart the
   backup once, in a restart window, by your own procedure. This one
   restart loads the binary of step 2 and the options.
5. When the backup is caught up, go on at
   [step 3 of the `mev-runner` guide](https://github.com/RetsinaSoftware/mev-runner/blob/main/INSTALL.md#3-verify-validator),
   which checks the running validator. Stop after its step 6 to keep the
   feed running without trading. Live execution is optional.

All options are in [OPERATOR.md](docs/mev/OPERATOR.md#validator-options).
