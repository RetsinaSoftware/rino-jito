# Out-of-Process MEV Feed and Control Wire Format (v1.0 / Protocol v1.6)

This document is the normative wire specification for:

1. **Feed records** delivered from the validator (or runner) to a module via
   `mev_on_record` (Feed Format `1.0`).
2. **Module requests** sent to the validator via `MevHost.subscribe`,
   `MevHost.query`, `MevHost.inject`, and `MevHost.gate_decision`.
3. **Control socket frames** exchanged between `mev-runner` and the validator
   (Control Protocol `1.6`).

The companion C ABI specification is [module-abi.md](module-abi.md).

## 1. General Wire Conventions

### 1.1 Byte order, alignment, and framing

- All multi-byte integers (`u16`, `u32`, `u64`) are **little-endian**.
- Reserved and alignment padding bytes (`_pad`) are written as `0x00`.
- Every record body is self-delimiting and padded to an **8-byte** boundary
  relative to the start of the body.
- Inside a shared-memory ring, every record begins with a 16-byte little-endian
  `RecordHeader` and is padded to a **16-byte** boundary:

  | Offset | Size | Field | Type | Description |
  | ---: | ---: | --- | --- | --- |
  | `0` | `4` | `len` | `u32` | Total ring record length (header + payload), multiple of `16`. |
  | `4` | `2` | `kind` | `u16` | Record kind (local to the ring; `0xFFFF` is `KIND_PAD` and never reaches a module). |
  | `6` | `2` | `flags` | `u16` | Top-level record flags (`0` on validator records in v1.0; `LOSS_FLAG_DESHRED` = `1 << 0` on runner-synthesized `LOSS` records from the dedicated deshred ring; unknown bits must be ignored by modules). |
  | `8` | `8` | `seq` | `u64` | Per-ring monotonic sequence number (`0` on runner-synthesized records). |

- When `mev_on_record` invokes a module, `payload` contains the bytes after the
  16-byte `RecordHeader`. For records copied from a ring, `len` is a multiple
  of 16 and includes `0` or `8` zero bytes of outer ring padding after an
  8-byte-aligned body. For runner-synthesized records (`LOSS`, `CAUGHT_UP`),
  `len` is the exact body length.
- Module-to-validator calls (`subscribe`, `query`, `inject`) take the **exact**
  body with no ring header and no outer 16-byte padding.

### 1.2 Forward-compatibility rules

Within feed major `1`, the validator may only add:

- new record `kind` values,
- new flag bits (top-level `flags` or record-level flag fields),
- new `TX_COMMIT` extension section kinds, and
- new trailing fields appended after the end of an existing record's body.

Every module **must** therefore obey these rules when reading feed records:

1. **Unknown `kind`**: ignore it (do not treat it as an error; assume no layout,
   not even `FeedPrefix`).
2. **Unknown flag bits**: ignore bits not assigned in the version the module
   understands.
3. **Unknown `TX_COMMIT` extension sections**: advance by `8 + round_up_8(len)`
   and ignore them.
4. **Trailing payload bytes**: after parsing the body of a known record, ignore
   any remaining bytes up to `len` (including bytes beyond the 0–8 bytes of
   16-byte ring padding). Never reject a feed record merely because `len` is
   larger than the v1.0 body.
5. **Never assume a record's size**: always bounds-check against `len`.

**Direction asymmetry**: forward-compatibility applies to the validator-to-
module feed only. Requests sent from runner/module to validator (`Subscribe`,
`GetAccounts`, `GetBanks`, `GetChangedAccounts`, `InjectRequest`, control
frames) use strict exact framing: unknown kinds, stray trailing bytes, or
non-zero padding are protocol faults.

### 1.3 Ring IDs

The validator exposes `K + 1` rings (`K >= 4`, given in `Welcome.feed_ring_count`):

| `ring_id` | Role |
| --- | --- |
| `0` | `RING_STATUS` — `BANK_STATUS` snapshots (`mevStatus` thread). |
| `1` | `RING_INJECT_RESULTS` — `INJECT_RESULT` records (published for every processed inject request, including clean `Unsupported` rejections when `--mev-inject` is off). |
| `2` | `RING_STANDALONE_STORES` — `ACCOUNT_WRITE` records outside transaction commits. |
| `3` | `RING_EVENTS` — `BANK_EVENT` and `SUBSCRIPTION_ACTIVE` records. |
| `4 .. K-1` | Per-thread pool rings — `TX_COMMIT` and `DESHRED_TX` records. When the validator reserves a dedicated SPSC deshred ring (default on `agave-validator`, advertised as `Welcome.deshred_ring_id` in protocol `>= 1.4`, typically ring `4`), that ring carries `DESHRED_WIRE_TX` exclusively and is never handed to commit threads. |
| `K` | Query-response ring — `QUERY_REPLY`, `BANKS_REPLY`, `CHANGED_REPLY`. |
| `0xFFFF_FFFF` | Runner-synthesized records not tied to a single ring (`LOSS` with cause `NoRing`, `CAUGHT_UP`). |

## 2. Common Feed Prefix (`FeedPrefix`)

Every defined v1.0 feed record begins with a 32-byte `FeedPrefix`. Unused
fields for a given kind are `0`.

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `publish_ns` | `u64` | `CLOCK_MONOTONIC` timestamp in nanoseconds at publish (or runner clock for synthesized records). |
| `8` | `8` | `slot` | `u64` | Bank slot. Always key state on `(slot, bank_id)` from the record prefix, never from the latest `BANK_STATUS`. |
| `16` | `8` | `bank_id` | `u64` | Unique bank identifier within the validator run. |
| `24` | `8` | `commit_seq` | `u64` | Global monotonic sequence across all transaction and standalone-store publications. |

**Cross-ring ordering**: records for the same bank can arrive out of order
across different rings (for example, multiple pool rings and ring `2`). Modules
reconstructing bank state must order writes by `commit_seq`. After
`SUBSCRIPTION_ACTIVE`, starting at its `prefix.commit_seq` watermark, every
subsequent `commit_seq` is either delivered in a record or accounted for by a
`LOSS` record.

## 3. Feed Records (Validator/Runner to Module)

Summary of assigned feed record kinds:

| Kind | Name | Body size | Producer |
| ---: | --- | --- | --- |
| `1` | `TX_COMMIT` | `144` + variable | Validator (pool rings `4..K-1`) |
| `2` | `ACCOUNT_WRITE` | `120` + variable | Validator (ring `2`) |
| `3` | `BANK_STATUS` | `128` | Validator (ring `0`) |
| `4` | `INJECT_RESULT` | `80` | Validator (ring `1`) |
| `5` | `DESHRED_TX` | `112` + variable | Validator (pool rings `4..K-1`) |
| `6` | `QUERY_REPLY` | `48` + variable | Validator (ring `K`) |
| `7` | `LOSS` | `48` | Runner (`seq = 0`) |
| `8` | `BANK_EVENT` | `56` | Validator (ring `3`) |
| `9` | `SUBSCRIPTION_ACTIVE` | `40` | Validator (ring `3`) |
| `10` | `BANKS_REPLY` | `64` + `40 * num` | Validator (ring `K`) |
| `11` | `CHANGED_REPLY` | `64` + `80 * num` | Validator (ring `K`, protocol `>= 1.2`) |
| `12` | `CAUGHT_UP` | `32` | Runner (`seq = 0`, `ring_id = 0xFFFF_FFFF`) |
| `13` | `DESHRED_WIRE_TX` | `112` + variable | Validator (dedicated deshred ring, `Welcome.deshred_ring_id`) |

---

### 3.1 `TX_COMMIT` (kind `1`)

A committed transaction, its optional resolved message (`TxBody`), its stored
account writes (`AccountWrite`), and optional extension sections.

#### 3.1.1 Fixed header (`TxCommit`, 144 bytes)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | Bank and `commit_seq`. |
| `32` | `64` | `signature` | `u8[64]` | First transaction signature. |
| `96` | `8` | `fee` | `u64` | Charged fee in lamports. |
| `104` | `8` | `compute_units` | `u64` | Consumed compute units. |
| `112` | `8` | `compute_unit_price` | `u64` | Compute unit price in micro-lamports (`0` if none). |
| `120` | `4` | `tx_index` | `u32` | Position in the block, or `0xFFFF_FFFF` (`TX_INDEX_UNKNOWN`) if unknown. |
| `124` | `4` | `err_code` | `u32` | `0` if executed without error; otherwise `TransactionError` discriminant + 1 (section 3.1.5). |
| `128` | `1` | `err_ix` | `u8` | Failing instruction index for `InstructionError`, else `0xFF` (`ERR_IX_NONE`). |
| `129` | `1` | `tx_flags` | `u8` | Origin and truncation/presence flags (below). |
| `130` | `2` | `num_writes` | `u16` | Number of `AccountWrite` entries following `TxBody`. |
| `132` | `4` | `body_len` | `u32` | Exact encoded byte length of `TxBody` (excluding outer padding). Must be `0` when `TX_BODY_OMITTED` is set. |
| `136` | `4` | `err_custom` | `u32` | Custom program error code for `InstructionError::Custom(code)`, else `0`. |
| `140` | `4` | `ext_len` | `u32` | Exact byte length of extension sections after writes. Must be `0` iff `TX_HAS_EXT` is clear. |

`tx_flags` bits:

| Mask / Bit | Constant | Meaning |
| --- | --- | --- |
| `0x07` (bits 0–2) | `TX_ORIGIN_MASK` | `0` `ReplayOrOther`, `1` `LeaderBanking`, `2` `LeaderBundle`, `3` `MevInject` (`4..=7` unassigned). |
| `1 << 3` (`0x08`) | `TX_WRITES_TRUNCATED` | Not every stored account of the transaction is included in the record. |
| `1 << 4` (`0x10`) | `TX_HAS_EXT` | Extension sections follow the writes (`ext_len != 0`). |
| `1 << 5` (`0x20`) | `TX_BODY_OMITTED` | Message body was omitted (`body_len == 0`). |

After offset `144`, the record contains in order:

1. `TxBody` (present iff `TX_BODY_OMITTED` is clear, length `body_len`), padded
   to an 8-byte boundary (note: a valid `TxBody` is already 8-byte aligned).
2. `num_writes` consecutive `AccountWrite` entries (each padded to 8 bytes).
3. `ext_len` bytes tiled by `ExtSection` entries (present iff `TX_HAS_EXT` is
   set).

#### 3.1.2 Resolved message (`TxBody`, 48-byte fixed header + variable)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `recent_blockhash` | `u8[32]` | Message recent blockhash. |
| `32` | `1` | `version` | `u8` | `0` Legacy, `1` V0, `2` V1. |
| `33` | `1` | `num_signers` | `u8` | Number of signer keys (`<= num_static_keys`; signers are the first `num_signers` static keys). |
| `34` | `1` | `num_lookup_tables` | `u8` | Number of address lookup table keys. |
| `35` | `1` | `_pad` | `u8` | Must be `0`. |
| `36` | `2` | `num_static_keys` | `u16` | Static account keys. |
| `38` | `2` | `num_loaded_writable` | `u16` | ALT-loaded writable keys. |
| `40` | `2` | `num_loaded_readonly` | `u16` | ALT-loaded read-only keys. |
| `42` | `2` | `num_instructions` | `u16` | Number of top-level instructions. |
| `44` | `4` | `_pad2` | `u8[4]` | Must be `0`. |

Let `num_keys = num_static_keys + num_loaded_writable + num_loaded_readonly`.
Following offset `48` of `TxBody`:

1. `keys`: `num_keys * 32` bytes (static keys, then loaded writable, then
   loaded read-only).
2. `lookup_table_keys`: `num_lookup_tables * 32` bytes.
3. `writable_bitmap`: `ceil(num_keys / 8)` bytes, LSB-first: key `i` is
   writable iff `(bitmap[i / 8] >> (i % 8)) & 1 == 1`. Unused high bits in the
   final byte (when `num_keys % 8 != 0`) must be `0`.
4. Zero padding to the next multiple of `8` bytes relative to the start of
   `TxBody`.
5. `num_instructions` instructions. Each instruction consists of:
   - `InstructionHeader` (8 bytes):

     | Offset | Size | Field | Type | Description |
     | ---: | ---: | --- | --- | --- |
     | `0` | `2` | `program_index` | `u16` | Index into `keys` (`< num_keys`). |
     | `2` | `2` | `num_accounts` | `u16` | Number of account indices. |
     | `4` | `4` | `data_len` | `u32` | Instruction data byte length. |

   - `num_accounts` little-endian `u16` account indices (each `< num_keys`).
   - `data_len` bytes of instruction data.
   - Zero padding to the next multiple of `8` bytes relative to the start of
     `TxBody`.

`TxBody` ends exactly at the end of the last instruction's 8-byte padding and
must equal `body_len`.

#### 3.1.3 Account entry (`AccountWrite`, 88-byte fixed header + variable)

Used inside `TX_COMMIT`, `ACCOUNT_WRITE`, and `QUERY_REPLY`.

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `pubkey` | `u8[32]` | Account public key. |
| `32` | `32` | `owner` | `u8[32]` | Account owner program pubkey. |
| `64` | `8` | `lamports` | `u64` | Account lamports. |
| `72` | `4` | `data_len` | `u32` | Actual length of the account's data in the bank. |
| `76` | `4` | `copied_len` | `u32` | Number of data bytes present in this entry (`<= data_len`). |
| `80` | `4` | `acct_flags` | `u32` | Account flags (below). |
| `84` | `4` | `_pad` | `u8[4]` | Must be `0`. |

Followed by `copied_len` bytes of account data and `0..7` zero padding bytes to
align the entry length to a multiple of `8`.

`acct_flags` bits:

| Bit | Constant | Meaning |
| --- | --- | --- |
| `1 << 0` (`0x01`) | `ACCT_EXECUTABLE` | Account is marked executable. |
| `1 << 1` (`0x02`) | `ACCT_DATA_TRUNCATED` | `copied_len < data_len` (cut by `max_account_bytes` or record/call budget). |
| `1 << 2` (`0x04`) | `ACCT_MISSING` | `QUERY_REPLY` only: account does not exist in the queried bank (`copied_len == 0`). Forbidden in `TX_COMMIT` and `ACCOUNT_WRITE`. |
| `1 << 3` (`0x08`) | `ACCT_CLOSED` | Account was closed (`lamports == 0` and `copied_len == 0`). |
| `1 << 4` (`0x10`) | `ACCT_DATA_OMITTED` | Account data not copied because subscription did not select it (or budget omitted it); `copied_len == 0`. |

Consistency invariants enforced by decoders:
- `copied_len <= data_len`.
- If `ACCT_DATA_OMITTED`, `ACCT_MISSING`, or `ACCT_CLOSED` is set, then `copied_len == 0`.
- If `ACCT_CLOSED` is set, then `lamports == 0`.
- If `ACCT_DATA_TRUNCATED` is set, then `copied_len < data_len`.
- If `copied_len < data_len`, then `ACCT_DATA_TRUNCATED` or `ACCT_DATA_OMITTED` must be set.
- `ACCT_MISSING` is valid only in `QUERY_REPLY`.

#### 3.1.4 Extension sections (`ExtSectionHeader`, 8 bytes + variable)

Extension sections tile `ext_len` bytes exactly. Each section is:

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `2` | `section_kind` | `u16` | Extension section kind (none assigned in v1.0). |
| `2` | `2` | `_pad` | `u8[2]` | Must be `0`. |
| `4` | `4` | `len` | `u32` | Byte length of section payload (excluding header and padding). |

Followed by `len` payload bytes and zero padding to a multiple of `8` bytes.
Modules must skip unknown `section_kind` values.

#### 3.1.5 `TxCommit.err_code` values

`0` indicates transaction success. Non-zero values are the `TransactionError`
discriminant + `1` (`u32::MAX` for any newly added upstream variant not yet
mapped):

| `err_code` | `TransactionError` variant | `err_code` | `TransactionError` variant |
| ---: | --- | ---: | --- |
| `0` | *(none — transaction succeeded)* | `21` | `WouldExceedMaxAccountCostLimit` |
| `1` | `AccountInUse` | `22` | `WouldExceedAccountDataBlockLimit` |
| `2` | `AccountLoadedTwice` | `23` | `TooManyAccountLocks` |
| `3` | `AccountNotFound` | `24` | `AddressLookupTableNotFound` |
| `4` | `ProgramAccountNotFound` | `25` | `InvalidAddressLookupTableOwner` |
| `5` | `InsufficientFundsForFee` | `26` | `InvalidAddressLookupTableData` |
| `6` | `InvalidAccountForFee` | `27` | `InvalidAddressLookupTableIndex` |
| `7` | `AlreadyProcessed` | `28` | `InvalidRentPayingAccount` |
| `8` | `BlockhashNotFound` | `29` | `WouldExceedMaxVoteCostLimit` |
| `9` | `InstructionError` (see `err_ix`, `err_custom`) | `30` | `WouldExceedAccountDataTotalLimit` |
| `10` | `CallChainTooDeep` | `31` | `DuplicateInstruction` |
| `11` | `MissingSignatureForFee` | `32` | `InsufficientFundsForRent` |
| `12` | `InvalidAccountIndex` | `33` | `MaxLoadedAccountsDataSizeExceeded` |
| `13` | `SignatureFailure` | `34` | `InvalidLoadedAccountsDataSizeLimit` |
| `14` | `InvalidProgramForExecution` | `35` | `ResanitizationNeeded` |
| `15` | `SanitizeFailure` | `36` | `ProgramExecutionTemporarilyRestricted` |
| `16` | `ClusterMaintenance` | `37` | `UnbalancedTransaction` |
| `17` | `AccountBorrowOutstanding` | `38` | `ProgramCacheHitMaxLimit` |
| `18` | `WouldExceedMaxBlockCostLimit` | `39` | `CommitCancelled` |
| `19` | `UnsupportedVersion` | `40` | `BailOut` |
| `20` | `InvalidWritableAccount` | `0xFFFF_FFFF` | Unmapped future variant |

---

### 3.2 `ACCOUNT_WRITE` (kind `2`)

A standalone account store outside transaction execution (for example sysvar
updates or rent/rewards stores), published on ring `2`.

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | Bank and `commit_seq`. |
| `32` | `88 + pad8(copied_len)` | `write` | `AccountWrite` | One account entry (section 3.1.3; `ACCT_MISSING` is forbidden). |

---

### 3.3 `BANK_STATUS` (kind `3`, 128 bytes)

Periodic snapshot of the validator's working bank and leader schedule,
published on ring `0`.

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | Working bank `slot` and `bank_id` (`commit_seq = 0`). |
| `32` | `1` | `leader_state` | `u8` | `0` `NotLeader`, `1` `LeaderBankActive`. |
| `33` | `7` | `_pad` | `u8[7]` | Must be `0`. |
| `40` | `8` | `parent_slot` | `u64` | Parent slot of the working bank. |
| `48` | `8` | `block_height` | `u64` | Block height of the working bank. |
| `56` | `32` | `last_blockhash` | `u8[32]` | Latest blockhash. |
| `88` | `8` | `root_slot` | `u64` | Current root slot. |
| `96` | `8` | `next_leader_slot` | `u64` | Next scheduled leader slot (`0` if none known). |
| `104` | `8` | `leader_range_end` | `u64` | End of current/next consecutive leader slot range. |
| `112` | `8` | `tick_height` | `u64` | Current tick height. |
| `120` | `8` | `max_tick_height` | `u64` | Maximum tick height of the working bank. |

---

### 3.4 `INJECT_RESULT` (kind `4`, 80 bytes)

Outcome of an inject request, published on ring `1`. When `--mev-inject` is off
(the default), `mevInject` stays parked and cleanly rejects valid-framing
requests with `3` (`Unsupported`) — or `1` (`BadEncoding`) / `2`
(`StaleGeneration`) if earlier checks fail — without touching banking or leader
state.

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | Target bank (`slot = bank_id = 0` if rejected before matching an active leader bank; `commit_seq = 0`). |
| `32` | `8` | `request_id` | `u64` | Echoed `InjectRequest.request_id`. |
| `40` | `8` | `generation` | `u64` | Session generation. |
| `48` | `8` | `recv_ns` | `u64` | Validator monotonic time when received. |
| `56` | `8` | `exec_start_ns` | `u64` | Validator monotonic time when execution started. |
| `64` | `8` | `done_ns` | `u64` | Validator monotonic time when completed. |
| `72` | `1` | `request_status` | `u8` | Overall `RequestStatus` (below). |
| `73` | `1` | `num_txs` | `u8` | Number of transactions in the request (`0..=4`). |
| `74` | `1` | `retries` | `u8` | Retry count (`AccountInUse` retries, up to `8` spaced by `50 µs`). |
| `75` | `1` | `_pad` | `u8` | Must be `0`. |
| `76` | `4` | `tx_status` | `u8[4]` | Per-transaction `TxStatus` (`0` `NotAttempted`, `1` `CommittedOk`, `2` `CommittedFailed`, `3` `NotIncluded`); entries `>= num_txs` are `0`. |

`RequestStatus` values and validator check order:

1. `1` `BadEncoding` — malformed `InjectRequest` framing or bincode/view decode failure.
2. `2` `StaleGeneration` — `generation` does not match the active session (also re-checked before each transaction/retry).
3. `3` `Unsupported` — `--mev-inject` is off, `REQ_ALL_OR_NOTHING` is set, or unknown `req_flags` bits are set.
4. `4` `DuplicateRequest` — `request_id` is not strictly greater than the previous accepted `request_id` in this generation.
5. `5` `RateLimited` — per-slot budget exceeded (`--mev-max-injects-per-slot` requests, `1x` txs, `2x` signatures, `4 KiB/req` decoded wire bytes); rejected requests consume budget and budgets persist across runner re-attach.
6. `6` `BamActive` — BAM is connected or a BAM URL is set.
7. `7` `NotLeader` — validator is not currently leader.
8. `8` `StaleBank` — active leader bank does not match `(target_slot, target_bank_id)` (also re-checked before each transaction/retry).
9. `9` `DuplicateTx` — duplicate transaction message within the request.
10. `10` `SigVerify` — ed25519 signature verification failed (the validator never signs for modules).
11. `11` `Sanitize` — transaction sanitization or address lookup table resolution failed.
12. `12` `Blacklisted` — transaction references a validator-blacklisted account (including the tip payment program).
13. `13` `AlreadyProcessed` — transaction signature already recorded in the bank's status cache (also checked during execution).
14. `17` `TriggerNotCommitted` — `REQ_REQUIRE_TRIGGER` is set and `trigger_signature` is not yet committed in the bank's status cache (checked pre-execution under the same status-cache read lock as `13`).
15. Execution outcomes (ordered prefix; execution stops on the first transaction that is not included, with PoH handover rescheduling unconditionally disabled):
    - `14` `AccountInUse` — account lock contention persisted after `8` retries at `50 µs` spacing.
    - `15` `CostLimit` — block/account cost limit exceeded.
    - `16` `RecordFailed` — PoH recording failed (e.g. bank froze).
    - `0` `Executed` — all transactions in the request were processed and committed (`CommittedOk` or `CommittedFailed`; committed transactions emit `TX_COMMIT` with `Origin::MevInject = 3`).

If strictly more than `64` requests within `1` second are rejected with codes
`1` (`BadEncoding`), `2` (`StaleGeneration`), or `10` (`SigVerify`), the
validator detaches the session (`DetachReason::ProtocolFault`). An unknown ring
record kind on the inject ring detaches the session immediately.

---

### 3.5 `DESHRED_TX` (kind `5`)

A resolved-message (`TxBody`) transaction decoded from shreds prior to replay
execution. The validator's lock-free raw-wire deshred hook emits
`DESHRED_WIRE_TX` (kind `13`, section 3.13) instead so V0 ALT lookup indices
are preserved without taking bank locks.

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | Slot (`bank_id = 0`, `commit_seq = 0`). |
| `32` | `4` | `shred_start` | `u32` | Starting shred index. |
| `36` | `4` | `shred_end_exclusive` | `u32` | Exclusive ending shred index. |
| `40` | `64` | `signature` | `u8[64]` | First transaction signature. |
| `104` | `4` | `body_len` | `u32` | Exact encoded length of the following `TxBody`. |
| `108` | `4` | `_pad` | `u8[4]` | Must be `0`. |

Followed by `TxBody` (section 3.1.2, length `body_len`), padded to 8 bytes.

---

### 3.6 `QUERY_REPLY` (kind `6`)

One chunk of the response to `GetAccounts`, published on ring `K`. A multi-chunk
reply sets `REPLY_MORE` on every chunk except the last.

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | Bank that was read and `commit_seq` loaded before the read. |
| `32` | `8` | `query_id` | `u64` | Echoed `GetAccounts.query_id`. |
| `40` | `2` | `num` | `u16` | Number of `AccountWrite` entries in this chunk (in request order). |
| `42` | `1` | `reply_flags` | `u8` | Shared reply flags (below). |
| `43` | `5` | `_pad` | `u8[5]` | Must be `0`. |

Followed by `num` `AccountWrite` entries (section 3.1.3; `ACCT_MISSING` is
allowed here).

Shared `reply_flags` bits (used across `QUERY_REPLY`, `BANKS_REPLY`, and
`CHANGED_REPLY`):

| Bit | Constant | Meaning |
| --- | --- | --- |
| `1 << 0` (`0x01`) | `REPLY_FROZEN` | Bank was frozen or rooted when read (usable as a consistent baseline). Mutually exclusive with `REPLY_LIVE`. |
| `1 << 1` (`0x02`) | `REPLY_LIVE` | Bank was not yet frozen (diagnostics only). Mutually exclusive with `REPLY_FROZEN`. |
| `1 << 2` (`0x04`) | `REPLY_BANK_NOT_FOUND` | Requested bank was not found in bank forks. |
| `1 << 3` (`0x08`) | `REPLY_MORE` | Additional reply records follow for this `query_id`. Mutually exclusive with `REPLY_ABORTED` (and with `REPLY_NOT_AVAILABLE` in `CHANGED_REPLY`). |
| `1 << 4` (`0x10`) | `REPLY_ABORTED` | Reply ended incomplete; no further records follow for this `query_id`. |
| `1 << 5` (`0x20`) | `REPLY_BANK_PASSED` | `QUERY_REPLY` only: root moved off the named bank's chain during the read; `num == 0`, sole record of reply — retry with a newer bank. |
| `1 << 6` (`0x40`) | `REPLY_NOT_AVAILABLE` | `CHANGED_REPLY` only: validator cannot list changed accounts for the requested scope (bank left write cache). Sole record, no bank or accounts. |
| `1 << 7` (`0x80`) | `REPLY_CLOSED_NOT_LISTED` | `CHANGED_REPLY` only (always set): closed accounts or accounts transferred to non-requested owners are not listed; query known keys directly. |

---

### 3.7 `LOSS` (kind `7`, 48 bytes)

Synthesized by `mev-runner` (`seq = 0`, `prefix.publish_ns` from runner clock,
other prefix fields `0`) whenever records are lost. Top-level record `flags` is
`0`, except when `cause != 3` (`EventsContention`) and `ring_id` equals the
validator's dedicated `Welcome.deshred_ring_id` (protocol `>= 1.4`), in which
case the runner sets `LOSS_FLAG_DESHRED` (`1 << 0` = `0x01`).

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | Runner clock in `publish_ns`; `slot = bank_id = commit_seq = 0`. |
| `32` | `4` | `ring_id` | `u32` | Affected ring ID, or `0xFFFF_FFFF` for `NoRing`. Matches `mev_on_record`'s `ring_id`. |
| `36` | `4` | `cause` | `u32` | `1` `RingFullOrGap`, `2` `NoRing`, `3` `EventsContention`, `4` `Overrun`. |
| `40` | `8` | `lost` | `u64` | Number of lost records, or `0xFFFF_FFFF_FFFF_FFFF` (`LOST_UNKNOWN`). Always `LOST_UNKNOWN` when `cause == 4` (`Overrun`). |

**Loss scope (`LossScope`)**: a `LOSS` tagged with `LOSS_FLAG_DESHRED` (on a
ring `>= 4`, distinct from `RING_NONE` and the query-response ring `K`, and not
`EventsContention`) or matching the known `deshred_ring_id` classifies as
`LossScope::Deshred`. Early deshredded transactions were dropped, while
committed account baselines and the bank tree are unaffected — modules do not
need to re-query accounts or rebuild `BankTree` on a `Deshred` loss.

---

### 3.8 `BANK_EVENT` (kind `8`, 56 bytes)

Bank lifecycle transition, published on ring `3`.

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | Bank `(slot, bank_id)` the event describes (`commit_seq = 0`). |
| `32` | `1` | `event` | `u8` | `1` `Created`, `2` `Frozen`, `3` `Rooted`, `4` `Dead`, `5` `Discarded`. |
| `33` | `7` | `_pad` | `u8[7]` | Must be `0`. |
| `40` | `8` | `parent_slot` | `u64` | Parent bank slot. |
| `48` | `8` | `parent_bank_id` | `u64` | Parent bank ID. |

---

### 3.9 `SUBSCRIPTION_ACTIVE` (kind `9`, 40 bytes)

Published on ring `3` after the validator has installed a new filter and waited
for every publisher using the previous filter to finish its in-flight call.

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | `commit_seq` holds the activation watermark (`slot = bank_id = 0`). Every store completed before this `commit_seq` was filtered by the previous subscription. |
| `32` | `8` | `sub_version` | `u64` | `SubscribeHeader.sub_version` that became active. |

---

### 3.10 `BANKS_REPLY` (kind `10`)

One chunk of the response to `GetBanks`, published on ring `K`.

#### Fixed header (`BanksReply`, 64 bytes)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | Publish timestamp and `commit_seq`. |
| `32` | `8` | `query_id` | `u64` | Echoed `GetBanks.query_id` (`0` for the runner's startup query). |
| `40` | `8` | `root_slot` | `u64` | Root slot when bank forks was snapshotted. |
| `48` | `8` | `root_bank_id` | `u64` | Root bank ID. |
| `56` | `2` | `num` | `u16` | Number of `BankEntry` elements following. |
| `58` | `1` | `reply_flags` | `u8` | Shared `reply_flags` (section 3.6). |
| `59` | `5` | `_pad` | `u8[5]` | Must be `0`. |

Followed by `num` `BankEntry` records (40 bytes each):

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `slot` | `u64` | Bank slot. |
| `8` | `8` | `bank_id` | `u64` | Bank ID. |
| `16` | `8` | `parent_slot` | `u64` | Parent slot. |
| `24` | `8` | `parent_bank_id` | `u64` | Parent bank ID. |
| `32` | `1` | `bank_flags` | `u8` | Bit 0 (`0x01`): `BANK_FROZEN`. |
| `33` | `7` | `_pad` | `u8[7]` | Must be `0`. |

---

### 3.11 `CHANGED_REPLY` (kind `11`)

One chunk of the response to `GetChangedAccounts` (protocol `>= 1.2`),
published on ring `K`. Each record with `CHANGED_BANK` set describes one bank
(named in `prefix.slot`, `prefix.bank_id`); a bank whose accounts exceed one
record continues in subsequent records naming the same bank.

#### Fixed header (`ChangedReply`, 64 bytes)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | Bank `(slot, bank_id)` when `CHANGED_BANK` is set; `commit_seq` loaded before listing banks. |
| `32` | `8` | `query_id` | `u64` | Echoed `GetChangedAccounts.query_id`. |
| `40` | `8` | `root_slot` | `u64` | Root slot when banks were listed. |
| `48` | `8` | `root_bank_id` | `u64` | Root bank ID. |
| `56` | `2` | `num` | `u16` | Number of `ChangedAccount` entries following. |
| `58` | `1` | `reply_flags` | `u8` | Shared `reply_flags` (section 3.6). |
| `59` | `1` | `bank_flags` | `u8` | Per-bank flags (below). |
| `60` | `4` | `_pad` | `u8[4]` | Must be `0`. |

`bank_flags` bits:

| Bit | Constant | Meaning |
| --- | --- | --- |
| `1 << 0` (`0x01`) | `CHANGED_BANK` | `prefix` names a bank. Without it, `num` must be `0`. |
| `1 << 1` (`0x02`) | `CHANGED_ROOTED` | Bank was rooted when listed. |
| `1 << 2` (`0x04`) | `CHANGED_NOT_FROZEN` | Bank was not yet frozen; `num == 0` (ask by bank ID after its `Frozen` event). |
| `1 << 3` (`0x08`) | `CHANGED_DISCARDED` | Bank was removed without being rooted; `num == 0`. |
| `1 << 4` (`0x10`) | `CHANGED_GONE` | One-bank query only: validator no longer has (or never had) this bank's writes; `num == 0`. |

Consistency rule: `num > 0` is valid only when `CHANGED_BANK` is set and none
of `CHANGED_NOT_FROZEN`, `CHANGED_DISCARDED`, or `CHANGED_GONE` is set.

Followed by `num` `ChangedAccount` records (80 bytes each):

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `pubkey` | `u8[32]` | Account public key. |
| `32` | `32` | `owner` | `u8[32]` | Account owner program pubkey. |
| `64` | `8` | `lamports` | `u64` | Lamports as last stored by this bank (`0` only if closed under a requested owner). |
| `72` | `8` | `data_len` | `u64` | Account data byte length. |

---

### 3.12 `CAUGHT_UP` (kind `12`, 32 bytes)

Synthesized by `mev-runner` (`seq = 0`, `flags = 0`, `ring_id = 0xFFFF_FFFF`),
at most once per millisecond and only when new records were delivered since the
previous `CAUGHT_UP`.

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | `publish_ns = T` (monotonic nanoseconds); `slot = bank_id = commit_seq = 0`. |

**Guarantee**: every record whose publication completed before `T` has been
delivered before this `CAUGHT_UP` record, and every loss among them has been
reported via `LOSS`. Because a record stamps its `publish_ns` before becoming
visible, a record with `publish_ns < T` whose publication finished after `T`
may still arrive later; conclusions apply to records known to have completed by
`T` (such as all writes of a bank once its `Frozen` `BANK_EVENT` has been
published before `T`).

---

### 3.13 `DESHRED_WIRE_TX` (kind `13`)

A raw canonical bincode `VersionedTransaction` emitted from `solComplDataSet`
when a completed data set is reconstructed from shreds prior to replay
execution. Additive within feed `1.0`; emitted on the validator's dedicated
SPSC deshred ring (`Welcome.deshred_ring_id`) only when the attached
subscription sets `SUB_WANT_DESHRED`. Preserves unresolved V0 address lookup
table (ALT) indices so modules can resolve them from their own account mirror
without the validator taking bank locks.

#### Fixed header (`DeshredWireTx`, 112 bytes)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `32` | `prefix` | `FeedPrefix` | `publish_ns` and `slot` set (`bank_id = 0`, `commit_seq = 0`). |
| `32` | `4` | `shred_start` | `u32` | Starting shred index of the completed data set. |
| `36` | `4` | `shred_end_exclusive` | `u32` | Exclusive ending shred index of the completed data set. |
| `40` | `64` | `signature` | `u8[64]` | First transaction signature. |
| `104` | `4` | `wire_len` | `u32` | Exact byte length of the following bincode `VersionedTransaction` bytes (must be `> 0`). |
| `108` | `4` | `deshred_flags` | `u32` | Deshred flags (below). |

Followed by `wire_len` canonical bincode `VersionedTransaction` wire bytes and
`0..7` zero padding bytes to align the body length to a multiple of `8`.

`deshred_flags` bits:

| Bit | Constant | Meaning |
| --- | --- | --- |
| `1 << 0` (`0x01`) | `DESHRED_ENTRY_FRAMED` | Transaction came from a framed completed data set `Entry`. |
| bits `1..31` | *(reserved)* | Reserved for future additive flags; preserved raw and ignored by modules that do not recognize them. |

Validator emission rules:
- Simple vote transactions are skipped.
- Catch-up slots strictly more than `4` slots behind `max_slots.shred_insert` are
  skipped so catch-up bursts do not consume tap-share budget.
- When `SUB_DESHRED_ALL` is clear (and the subscription key set is non-empty),
  a transaction matches if any static account key or V0 ALT table account key
  matches the subscription filter. When `SUB_DESHRED_ALL` is set (requires
  `SUB_WANT_DESHRED`), all non-vote deshredded transactions are delivered
  regardless of the key filter.
- Transactions whose encoded record would exceed `--mev-max-record-bytes` are
  skipped without truncation (counted in `deshred_oversize`, with no
  `commit_seq` hole).
- Publishing never blocks if the dedicated deshred ring is full; any resulting
  gap is reported as `LOSS` with `LOSS_FLAG_DESHRED`.

## 4. Module-to-Validator Requests

All requests in this section use **exact framing** (no trailing bytes, all
reserved/padding bytes `0`).

### 4.1 Subscription body (`MevHost.subscribe`)

Passed directly to `host->subscribe(ctx, sub, len)`. The runner wraps it in a
control `Subscribe` frame by prepending `generation: u64`.

#### `SubscribeHeader` (24 bytes)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `sub_version` | `u64` | Module-chosen version echoed in `SUBSCRIPTION_ACTIVE`. |
| `8` | `4` | `flags` | `u32` | Bit 0 (`0x01`): `SUB_FULL_WRITE_SET`; Bit 1 (`0x02`): `SUB_WANT_DESHRED`; Bit 2 (`0x04`): `SUB_DESHRED_ALL` (deliver all non-vote deshredded transactions regardless of the key filter; valid only when `SUB_WANT_DESHRED` is also set — setting bit 2 without bit 1 is rejected as invalid flags). |
| `12` | `4` | `max_account_bytes` | `u32` | Per-account data copy cap in bytes. The validator applies `min(sub.max_account_bytes, validator.max_account_bytes)`: `0` copies no account data; pass `0xFFFF_FFFF` (`u32::MAX`) to accept the validator's full cap. |
| `16` | `4` | `num_owner_programs` | `u32` | Number of owner program pubkeys (`<= 256`). |
| `20` | `4` | `num_accounts` | `u32` | Number of account pubkeys (`<= 65,536`). |

Followed immediately by:
- `num_owner_programs * 32` bytes of owner program pubkeys, then
- `num_accounts * 32` bytes of account pubkeys.

Total length must equal `24 + 32 * (num_owner_programs + num_accounts)` (at
most `2,105,368` bytes).

### 4.2 Query requests (`MevHost.query`)

Query requests travel on the query-request ring (`QUERY_REQ_MAX_RECORD_BYTES = 4,096`
including the 16-byte ring header). Every query request carries `generation`,
which must equal `host->generation`.

#### 4.2.1 `GetAccounts` (kind `1`)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `query_id` | `u64` | Module-chosen correlation ID echoed in `QUERY_REPLY`. |
| `8` | `8` | `generation` | `u64` | Must equal `host->generation`. |
| `16` | `8` | `bank_slot` | `u64` | Target bank slot (`0` with `bank_id == 0` queries current root). |
| `24` | `8` | `bank_id` | `u64` | Target bank ID (`0` with `bank_slot == 0` queries current root). |
| `32` | `2` | `num_keys` | `u16` | Number of account keys (`0..=100`). |
| `34` | `6` | `_pad` | `u8[6]` | Must be `0`. |

Followed by `num_keys * 32` bytes of account pubkeys (total `40 + 32 * num_keys`,
at most `3,240` bytes).

#### 4.2.2 `GetBanks` (kind `2`, 16 bytes)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `query_id` | `u64` | Module-chosen correlation ID echoed in `BANKS_REPLY`. |
| `8` | `8` | `generation` | `u64` | Must equal `host->generation`. |

#### 4.2.3 `GetChangedAccounts` (kind `3`, protocol `>= 1.2`)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `query_id` | `u64` | Correlation ID echoed in `CHANGED_REPLY`. |
| `8` | `8` | `generation` | `u64` | Must equal `host->generation`. |
| `16` | `8` | `from_slot` | `u64` | Used iff `form == 1` (all banks with `slot > from_slot`); must be `0` when `form == 2`. |
| `24` | `8` | `bank_slot` | `u64` | Used iff `form == 2`; must be `0` when `form == 1`. |
| `32` | `8` | `bank_id` | `u64` | Used iff `form == 2`; must be `0` when `form == 1`. |
| `40` | `2` | `num_owners` | `u16` | Number of owner program pubkeys (`0..=120`). |
| `42` | `1` | `form` | `u8` | `1` (`CHANGED_FROM_SLOT`) or `2` (`CHANGED_ONE_BANK`). |
| `43` | `5` | `_pad` | `u8[5]` | Must be `0`. |

Followed by `num_owners * 32` bytes of owner program pubkeys (total
`48 + 32 * num_owners`, at most `3,888` bytes).

### 4.3 Inject request (`MevHost.inject`, kind `1` on inject ring)

Validator-side own-leader transaction injection is opt-in via `--mev-inject`
(off by default; requires `--mev-socket` and excludes `--bam-url`), with
per-slot budgets controlled by `--mev-max-injects-per-slot` (default `64`
requests, `64` txs, `128` signatures, `256 KiB` decoded wire bytes per slot).
When `--mev-inject` is enabled on a protocol `>= 1.5` validator, `Welcome`
advertises `WELCOME_CAP_INJECT` (`1 << 0`), `mev-runner` sets
`MEV_HOST_CAP_INJECT` (`1ULL << 0`) in `MevHost.capabilities` (ABI `1.1`), and
`MevHost.inject` validates, orders (`request_id` strictly increasing), and
publishes requests onto the session's shared-memory inject ring. When
`--mev-inject` is off (or the validator speaks protocol `<= 1.4`),
`mev-runner`'s `MevHost.inject` returns `MEV_UNAVAILABLE` (`-4`) for valid
requests without touching shared memory, and validator-side `mevInject` rejects
any direct ring writes cleanly with `RequestStatus::Unsupported` (`3`):

#### `InjectRequest` (120 bytes + 1–4 transactions)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `request_id` | `u64` | Strictly increasing within a generation. |
| `8` | `8` | `generation` | `u64` | Session generation. |
| `16` | `8` | `target_slot` | `u64` | Target leader slot. |
| `24` | `8` | `target_bank_id` | `u64` | Target leader bank ID. |
| `32` | `8` | `trigger_commit_seq` | `u64` | Informational trigger `commit_seq` (`0` if none). |
| `40` | `8` | `submit_ns` | `u64` | Runner/module monotonic timestamp. |
| `48` | `64` | `trigger_signature` | `u8[64]` | Required committed signature when `REQ_REQUIRE_TRIGGER` is set. |
| `112` | `2` | `req_flags` | `u16` | Bit 0 (`0x01`): `REQ_ALL_OR_NOTHING` (unsupported in v1); Bit 1 (`0x02`): `REQ_REQUIRE_TRIGGER`. |
| `114` | `1` | `num_txs` | `u8` | Number of wire transactions (`1..=4`). |
| `115` | `5` | `_pad` | `u8[5]` | Must be `0`. |

Followed by `num_txs` entries, each consisting of:
- `InjectTxHeader` (8 bytes): `len: u16` (`<= 1,232`), `_pad: u8[6]` (zero).
- `len` bytes of bincode-serialized `VersionedTransaction`.
- Zero padding to a multiple of `8` bytes.

Maximum encoded body is `5,080` bytes (`INJECT_MAX_RECORD_BYTES = 8,192`).

### 4.4 Gate decision (`MevHost.gate_decision`, kind `2` on inject ring)

Added in ABI `1.2` / control protocol `1.6` (`WELCOME_CAP_GATE = 1 << 1` /
`MEV_HOST_CAP_GATE = 1ULL << 1`), advertised whenever `--mev-inject` is enabled
so the validator's bounded market gate can be armed or disarmed at runtime via
`setMevGate` without reconnecting.

Carried on the existing inject ring as fixed-size POD record kind `2`
(`KIND_GATE_DECISION = 2`), with zero pointers, explicit padding, no
`INJECT_RESULT` reply, and no charge against per-slot inject budgets. Sending
kind `2` on a session negotiated below protocol `1.6`, or with invalid length,
non-zero padding, or an unknown `decision` code, is a protocol fault.

#### `GateDecision` (88 bytes; 112 bytes with ring header + alignment pad)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `generation` | `u64` | Session generation. |
| `8` | `8` | `slot` | `u64` | Leader slot of the trigger transaction. |
| `16` | `64` | `trigger_signature` | `u8[64]` | First signature of the trigger transaction. |
| `80` | `1` | `decision` | `u8` | `0` = `DoneNoArb` (release market gate immediately), `1` = `PendingBuild` (extend `decision_wait_us` up to hard `wait_us`). |
| `81` | `7` | `_pad` | `u8[7]` | Must be `0`. |

## 5. Control Socket Protocol (v1.6)

Exchanged over the validator's Unix domain `SOCK_STREAM` socket. Every frame
begins with an 8-byte little-endian `FrameHeader`:

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `4` | `total_len` | `u32` | Total frame length including these 8 bytes (`8 ..= 4,194,304`). |
| `4` | `4` | `kind` | `u32` | Frame kind (below). |

### 5.1 Version negotiation and growth rules

- Both `Hello` and `Welcome` carry `protocol_version = MEV_VERSION(major, minor)`
  (this build speaks `1.6`).
- Majors must match (`1`). Otherwise the validator sends `Reject` code `1` and
  closes the connection, and the runner exits with code `3`.
- The session runs at `negotiated_minor = min(runner_minor, validator_minor)`:
  - `1.0`: `Hello`, `Welcome`, `Reject`, `Subscribe`, `Goodbye`, `Detach`,
    `GetAccounts`, `GetBanks`.
  - `1.1`: adds optional `ModuleInfo` (kind `7`).
  - `1.2`: adds `GetChangedAccounts` (query kind `3`) and `CHANGED_REPLY`
    (feed kind `11`).
  - `1.3`: assigns `Welcome.shred_version` (offset `212`).
  - `1.4`: appends `Welcome.deshred_ring_id` (offset `216`) plus `4` reserved
    zero bytes (`224` bytes total). A `1.3` runner ignores the trailing `8`
    bytes of a `>= 1.4` `Welcome`; a `>= 1.4` runner accepts a `216`-byte `1.3`
    `Welcome` and reads `deshred_ring_id = 0` and `capabilities = 0`.
  - `1.5`: assigns `Welcome.capabilities` (`u32` at offset `220`, replacing
    `1.4`'s 4-byte zero pad while keeping `Welcome` at `224` bytes). Bit 0
    (`WELCOME_CAP_INJECT = 1 << 0`) is set iff `--mev-inject` is enabled on the
    validator. A `>= 1.5` validator writes `capabilities = 0` when
    `negotiated_minor < 5` so `1.4` runners see zero in `_deshred_pad`; a
    `>= 1.5` runner talking to a `<= 1.4` validator sees `capabilities = 0`
    (`inject_enabled = false`).
  - `1.6`: assigns bit 1 of `Welcome.capabilities` (`WELCOME_CAP_GATE = 1 << 1`)
    and inject-ring record kind `2` (`KIND_GATE_DECISION`, 88-byte
    `GateDecision`). Bit 1 is set iff `--mev-inject` is enabled and
    `negotiated_minor >= 6`; bits `2..31` are reserved and must be `0`. A `1.6`
    validator leaves bit 1 zero when talking to a `1.5` runner; a `1.6` runner
    talking to a `1.5` validator leaves `MEV_HOST_CAP_GATE` clear and returns
    `MEV_UNAVAILABLE` from `gate_decision`.
- `Hello` (up to `256` payload bytes) and `Welcome` (up to `1,024` payload
  bytes) may append fields in 8-byte steps in later minors. A receiver ignores
  bytes beyond the layout it knows only when the peer states a higher minor of
  major `1`; for a known minor, the payload length must match exactly.
- Runner-to-validator frames and query kinds are restricted to
  `negotiated_minor`; any higher kind is a protocol fault.
- Validator-to-runner notices with bit 31 (`0x8000_0000`, `OPTIONAL_KIND_BIT`)
  set may be skipped by older runners (up to `4,096` payload bytes).

### 5.2 Control frame layouts

| Kind | Frame | Sender | Payload bytes | Min minor |
| ---: | --- | --- | --- | --- |
| `1` | `Hello` | Runner | `24` (may grow in 8 B steps to `256`) | `1.0` |
| `2` | `Welcome` | Validator | `216` (`1.0–1.3`) / `224` (`1.4–1.6`; may grow in 8 B steps to `1,024`) + 2 `SCM_RIGHTS` fds (`V`, `R`) | `1.0` |
| `3` | `Reject` | Validator | `8` (fixed in all versions) | `1.0` |
| `4` | `Subscribe` | Runner | `32 + 32 * (owners + accounts)` (max `2,105,376`) | `1.0` |
| `5` | `Goodbye` | Runner | `8` | `1.0` |
| `6` | `Detach` | Validator | `8` | `1.0` |
| `7` | `ModuleInfo` | Runner (optional) | `144` | `1.1` |

#### `Hello` (kind `1`, 24 bytes)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `magic` | `u64` | `0x3256_454D_4F4E_4952` (`b"RINOMEV2"` little-endian). |
| `8` | `4` | `protocol_version` | `u32` | Runner's packed protocol version. |
| `12` | `4` | `flags` | `u32` | `0` (unknown bits ignored). |
| `16` | `4` | `pid` | `u32` | Runner PID. |
| `20` | `4` | `_pad` | `u8[4]` | Must be `0`. |

#### `Welcome` (kind `2`, 216 bytes in v1.0–1.3 / 224 bytes in v1.4–1.6, accompanied by `V` and `R` fds via `SCM_RIGHTS`)

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `generation` | `u64` | Non-zero session generation. |
| `8` | `4` | `layout_version` | `u32` | `1`. |
| `12` | `4` | `feed_ring_count` | `u32` | `K` (`>= 4`; `V` holds `K + 1` rings, ring `K` is query-response). |
| `16` | `8` | `v_bytes` | `u64` | Size of `V` region (multiple of 2 MiB). |
| `24` | `8` | `r_bytes` | `u64` | Size of `R` region (multiple of 2 MiB). |
| `32` | `8` | `feed_ring_bytes` | `u64` | Capacity of each feed ring (power of two `>= 4,096`). |
| `40` | `8` | `inject_ring_bytes` | `u64` | Capacity of inject ring. |
| `48` | `8` | `query_ring_bytes` | `u64` | Capacity of query-request and query-response rings. |
| `56` | `8` | `feed_headers_offset` | `u64` | Offset of feed ring headers in `V`. |
| `64` | `8` | `feed_data_offset` | `u64` | Offset of ring 0 data area in `V`. |
| `72` | `8` | `feed_stride` | `u64` | Stride between consecutive feed ring data areas in `V`. |
| `80` | `8` | `feed_tails_offset` | `u64` | Offset of consumer tail slots in `R`. |
| `88` | `8` | `inject_header_offset` | `u64` | Offset of inject ring header in `R`. |
| `96` | `8` | `inject_data_offset` | `u64` | Offset of inject ring data in `R`. |
| `104` | `8` | `query_req_header_offset` | `u64` | Offset of query-request ring header in `R`. |
| `112` | `8` | `query_req_data_offset` | `u64` | Offset of query-request ring data in `R`. |
| `120` | `8` | `query_rsp_data_offset` | `u64` | Offset of query-response ring data in `V`. |
| `128` | `32` | `identity` | `u8[32]` | Validator identity pubkey. |
| `160` | `32` | `validator_version` | `u8[32]` | NUL-padded version text (no non-NUL bytes after first NUL). |
| `192` | `4` | `max_account_bytes` | `u32` | Validator account copy cap (`<= 1 MiB`). |
| `196` | `4` | `max_record_bytes` | `u32` | Validator record cap (`<= 4 MiB`; effective ring cap is `min(max_record_bytes, feed_ring_bytes / 4)` rounded down to 16 B). |
| `200` | `4` | `max_commit_call_bytes` | `u32` | Validator per-commit-call byte cap (`<= 4 MiB`). |
| `204` | `4` | `protocol_version` | `u32` | Validator's packed protocol version. |
| `208` | `4` | `feed_version` | `u32` | Feed version delivered in this session (`1.0`). |
| `212` | `4` | `shred_version` | `u32` | Validator shred version (protocol `>= 1.3`), or `0` if unstated/older minor. |
| `216` | `4` | `deshred_ring_id` | `u32` | Dedicated SPSC deshred feed ring ID (`>= 4`, `< K`) in protocol `>= 1.4`; `0` if below `1.4` or no dedicated deshred ring is reserved. |
| `220` | `4` | `capabilities` | `u32` | Session capability bitmask (protocol `>= 1.5`; `0` in `1.4`). Bit 0 (`WELCOME_CAP_INJECT = 1 << 0`) is set iff `--mev-inject` is enabled and `negotiated_minor >= 5`; bit 1 (`WELCOME_CAP_GATE = 1 << 1`) is set iff `--mev-inject` is enabled and `negotiated_minor >= 6`; bits `2..31` are reserved and must be `0`. |

**Record-budget sizing note**: `--mev-max-account-bytes` is capped at `1 MiB`
while `--mev-max-record-bytes` and `--mev-max-commit-call-bytes` are capped at
`4 MiB` (default `--mev-max-record-bytes` remains `262,144`). Operators setting
`--mev-max-account-bytes` up to `1 MiB` should set `--mev-max-record-bytes`
strictly higher (e.g., `2–4 MiB`, with `--mev-feed-ring-bytes >= 4 * max_record_bytes`)
so multi-account `TX_COMMIT` records carrying a large account do not truncate
trailing smaller accounts.

#### `Reject` (kind `3`, 8 bytes)

`code: u32` at offset `0`, `_pad: u8[4]` zero at offset `4`.
Codes: `1` `ProtocolOrVersion`, `2` `Credentials`, `3` `RateLimit`, `4`
`RetireBacklog`, `5` `ResourceFailure`.

#### `Subscribe` (kind `4`)

`generation: u64` at offset `0`, followed immediately by the subscription body
(section 4.1).

#### `Goodbye` (kind `5`, 8 bytes)

`generation: u64` at offset `0`.

#### `Detach` (kind `6`, 8 bytes)

`code: u32` at offset `0`, `_pad: u8[4]` zero at offset `4`.
Codes: `1` `Replaced`, `2` `WatchdogTimeout`, `3` `ProtocolFault`, `4`
`Administrative`, `5` `Budget`, `6` `Shutdown`.

#### `ModuleInfo` (kind `7`, 144 bytes, protocol `>= 1.1`)

Sent at most once per session by the runner (after activation, before first
`Subscribe`) when the module exports `mev_module_info`:

| Offset | Size | Field | Type | Description |
| ---: | ---: | --- | --- | --- |
| `0` | `8` | `generation` | `u64` | Session generation. |
| `8` | `1` | `name_len` | `u8` | Length of `name` (`<= 64`). |
| `9` | `1` | `version_len` | `u8` | Length of `version` (`<= 64`). |
| `10` | `6` | `_pad` | `u8[6]` | Must be `0`. |
| `16` | `64` | `name` | `u8[64]` | First `name_len` bytes of module name; remaining bytes must be `0`. |
| `80` | `64` | `version` | `u8[64]` | First `version_len` bytes of module version; remaining bytes must be `0`. |
