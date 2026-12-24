# Standalone C Module Example

[`minimal_module.c`](minimal_module.c) is a complete C11 MEV module compiled
against [`mev-api/include/mev_module.h`](../../../mev-api/include/mev_module.h)
alone, with zero Rust dependencies.

It demonstrates:

- Required ABI exports (`mev_abi_version`, `mev_create`, `mev_on_record`,
  `mev_destroy`) and optional `mev_module_info`.
- Defensive ABI version and `MevHost.size` checks in `mev_create`.
- Configuration parsing (`--set sub_version=1`, `--set full_write_set=0|1`).
- Submitting a subscription via `host->subscribe` using explicit little-endian
  wire encoding.
- Forward-compatible feed handling: ignoring unknown record kinds, unknown flag
  bits, unknown `TX_COMMIT` extension sections, and trailing payload bytes.

## Build (C compiler only)

```bash
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -shared -fPIC \
    -I mev-api/include \
    docs/mev/examples/minimal_module.c \
    -o libmev_minimal_c_example.so
sha256sum libmev_minimal_c_example.so
```

## Run with `mev-runner`

```bash
mev-runner \
    --socket /run/mev/validator.sock \
    --module ./libmev_minimal_c_example.so \
    --module-sha256 "<sha256-from-above>" \
    --set sub_version=1
```

An automated end-to-end test in `mev-runner` compiles `minimal_module.c` with
the C compiler and runs it inside `mev-runner` against a test validator.
