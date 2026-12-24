# MEV feed metrics

Setup and operation are in [OPERATOR.md](OPERATOR.md).

The admin RPC `mevStatus` returns
[`MevAdminStatus`](../../core/src/mev/mod.rs).
[`report`](../../mev-host/src/service.rs) writes one `mev-feed` datapoint
per metrics period. For the ring-lock fields, admin counts and maxima cover
the lifetime of the host.

It sends two measurements, `mev-feed` and, for each owned statistics slot
that tapped in the period, `mev-feed-slot`. They are queued if the log filter
enables INFO for `solana_mev_host::metrics` or for `mev_host::service`. The
validator's default filter, `solana=info,agave=info`, enables the first. To
turn them off under a broader filter such as `info`, turn off both:
`info,solana_mev_host::metrics=off,mev_host=off`. That leaves the host's
operator log on. The older form `info,solana_mev_host=off,mev_host=off` still
turns the metrics off, but hides every line of that log too, errors included.
This only decides whether the points are queued. `SOLANA_METRICS_CONFIG` sets
where they are sent, and the `solana_metrics::metrics` target only controls
whether the metrics thread also writes them to the text log.

## The host's operator log

Every line the host writes to the text log has the target `solana_mev_host`,
which the validator's default filter shows. Lines that a runner can cause
repeatedly are limited, each kind on its own, per host and in any 60 s:

| Kind | Lines in any 60 s |
| --- | --- |
| a session attached | 20 |
| a session ended, also at shutdown | 20, with one kept for each [detach reason](OPERATOR.md#detach-reasons), so at most 13 for one reason |
| `mlock` of a session's region R failed | 4 |
| no budget ledger for a session | 4 |
| a ready runner refused because a BAM URL is set | 4 |
| the memory of retired sessions could not be released | 4 |
| `SUBSCRIPTION_ACTIVE` waits for a thread that still uses an earlier session or the replaced filter, after 1 s and then every 60 s | 4 |

The next line of a kind that is logged says how many were left out before it.
If there is none, the session thread reports the rest in one warning as it
ends: `mev host: suppressed lines not reported before: attach=...`. That
warning is best effort. It is missing if the thread is stuck, and can follow the
final sample if the thread was detached.

Before a limited line is counted, the host asks the logger whether the target
and level are enabled. If not, the line uses up no limit and is not reported as
left out. A logger that also filters by message text can still drop a line that
was counted.

Leaving a line out changes no counter: `attaches`, the `detach_*` fields and the
others are updated as before. Not limited are the warnings written once, the
error `mev host: no further session is admitted until the validator restarts`,
written once when `--mev-max-unreleased-sessions` is reached, and the teardown
diagnostics, which are finite: one per generation still pinned and one per
thread detached, and the one overrun warning.

## `attached` means publishers can tap the session

`mevStatus` reports `attached` once a session is installed and its gate is
open. The validator's own hooks are switched on before that, and on a detach
they are switched off after `attached` has turned false.

While a new session is being installed and is not attached yet, `generation`
and `sessionMlockErrno` still describe the last session that was detached.
Before the first detach they are 0 and `null`. When one session replaces
another, they change from the old one to the new one and `attached` stays true.

`mevDetach` posts a request and does not wait for the detach. Its response
names the generation of the installed session, which can be a new one that
`mevStatus` does not report attached yet. The session thread detaches that
generation if it is still current when it takes the request. A request for an
older generation never detaches its replacement.

Once MEV is asked to stop, no new tap starts and `attached` is false, also
before the session has been detached. Until it is, `generation` and
`sessionMlockErrno` describe the session detached before it, or are 0 and
`null`. Taps already under way keep their session, and the shutdown waits for
them up to its deadline below. The validator's hooks can stay on until the
session is detached, with nothing to publish to. The stopping host stays
installed until its shutdown is over, so `mevStatus` and `mevDetach` still
reach it, and after an
[incomplete shutdown](#an-incomplete-shutdown-leaves-the-host-installed) beyond
that. `mevDetach` still names an installed session, but once the session thread
has seen the stop, that session ends as `detach_shutdown`.

In a periodic `mev-feed` sample, `attached` says whether the status thread's
round found a session attached when it started. `generation` is read when the
sample is written. A session can attach or detach in between, so the two can
describe different moments.

## Wake detectors approximate their limits at a window boundary

Either detector in [`park.rs`](../../mev-api/src/park.rs) detaches the
session with `detach_budget`, cause
[`detach_budget_wake_limits`](#budget-detaches-name-their-cause).

- Deferred wakes trip above 10,000 in one 1 s window of the session.
- Direct wakes that woke nobody trip above 10,000 in one 1 s clock window,
  or after a run of at least 64 lasting 100 ms.

Producers count with the publication timestamp they already hold and read
no fresh clock. An event stamped in one window can arrive after another
thread opened the next, and it counts in the newer window. The stored
window only advances. The error is at
most the number of threads publishing at the boundary. 10,001 in the
earlier window can escape. 10,000 in the later window can latch.

## Budget detaches name their cause

`detach_budget` is the sum of three counts, in every `mev-feed` sample and in
`mevStatus`. More on what to do is in
[OPERATOR.md](OPERATOR.md#what-to-do-about-a-budget-detach).

| `mev-feed`, since the previous sample | `mevStatus`, since the host started | Cause | What to do |
| --- | --- | --- | --- |
| `detach_budget` | `detachBudget` | any of the three | see its cause |
| `detach_budget_tap_share` | `detachBudgetTapShare` | a publishing thread, or a [cell](#service-windows-the-validators-default-tap-share-budget) with service windows, went over the tap share of five windows, with service windows [exactly timed ones](#a-suspicion-is-checked-before-a-detach) | narrow the subscription: fewer accounts, programs or record types |
| `detach_budget_wake_limits` | `detachBudgetWakeLimits` | a [wake limit](#wake-detectors-approximate-their-limits-at-a-window-boundary) was exceeded | remove an `after` below 50 from the runner's [`--idle` option](OPERATOR.md#how-the-runner-waits), or set a higher one, or use `--idle spin`; check that the runner gets its CPU promptly |
| `detach_budget_subscription_keys` | `detachBudgetSubscriptionKeys` | the host could not index the keys of a Subscribe | probe limit in the log: attach again, then change or reduce the keys; not allocated: check the host's memory |

The line about the end of the session names the cause:

```text
mev session 7 ended (reason index 5, cause tap_share: measured 25000 ppm, limit 20000 ppm)
mev session 7 ended (reason index 5, cause wake_limits)
mev session 7 ended (reason index 5, cause subscription_keys: the keys could not be placed within the probe limit)
mev session 7 ended (reason index 5, cause subscription_keys: the key table could not be allocated)
```

- **One cause, by fixed priority.** Each cause is requested on its own. The
  session thread decides in every round, and again after a Subscribe whose keys
  it could not index. From the requests it observed, it selects `tap_share`,
  otherwise `wake_limits`, otherwise `subscription_keys`. A stop of the
  validator comes before a `mevDetach`, and that before every budget. The
  priority says nothing about which request was made first. The requests are
  read one after the other, so one that arrives after it was looked for can
  miss that decision. Only the selected cause gets the count and the line of
  the end.
- **What took effect is counted.** If the shutdown takes the session before
  the session thread has ended it for a budget, the end is `detach_shutdown`,
  in the counters, the log and the message to the runner.
- **The measured share** is the one that decided: the spend of five closed
  windows over their total length. With service windows it is that of the cell
  that was over, over the cell's own windows, and it is
  [exact](#a-suspicion-is-checked-before-a-detach): no sampled estimate is in
  it. If several were over at the same
  close, it is the largest. On a stock host it is that of one thread, over five
  times `tap_share_window_ns`. If several threads go over at about the same
  time, it is the first share recorded. It is rounded down, so a share just
  above the limit can read as the limit itself. A long tap counts whole in the
  window it ends in, so it can be above 1000000. With service windows, a value too large for 64 bits reads 18446744073709551615.

`last_tap_share_detach_ppm` in `mev-feed` and `lastTapShareDetachPpm` in
`mevStatus` keep this share for the last session that ended for `tap_share`. It
is a gauge, not a delta: 0 until there is such an end, then kept until the
next one, also while later sessions attach or end for another reason. A
request that did not end the session changes nothing. When such an end is
counted, its share is already there. `mev-feed` sends at most
9223372036854775807.

## Interval deltas appear exactly once

`published`, `dropped_ring_full`, the `detach_*` fields, the two lock misses,
`ring2_match_index_overflow_stores`, the four `hold_over_1us` and the four
`hold_count` are deltas since the previous datapoint. Each event
is counted once across the periodic and final samples. `released_sessions`,
`unreleased_sessions` and `session_direct_zero_wakes` are sampled totals.
`attached` and `generation` are state, `last_tap_share_detach_ppm` is a
[gauge](#budget-detaches-name-their-cause), and so are `live_tap_share_ppm` and
`live_tap_share_exact`. `tap_share_suspicions` and `tap_share_confirmed` are
[deltas](#a-suspicion-is-checked-before-a-detach). The four `hold_max_ns` are interval
maxima.

`tx_commit_plan_fallback_calls_total` is not a delta: it is the
process-lifetime count, never reset and carried across host replacement, of
`TX_COMMIT` commit calls of more than 256 transactions that took the staged
loop on the windowed route, as it stood when the datapoint was taken,
periodic or final. On a stock host it stays 0 (the staged route is not a
fallback there).

`max_thread_window_tap_ns` and `max_thread_tap_share_ppm` depend on the
host's budget. With service windows, the validator's default, they are the
maxima over the epochs fully closed since the previous datapoint, and 0 when
none closed (see "Service windows" below). On a stock host they keep their
stock meaning, given there too. Both describe single windows, while the limit
is judged over five: a share above 20000 here is not by itself a detach.

`taps` (a count) and `tap_ns` (nanoseconds) are deltas too. A publishing
thread records them while it still holds its session, and shutdown waits until
every session has been released, including one replaced earlier. The final
sample therefore waits for the slowest publisher, up to the shutdown deadline
below, and publishers never wait for shutdown. This relies on the session
thread ending normally. A panic in it ends the validator process.

The status thread writes the periodic samples. The final sample is written by
the shutdown itself, when the MEV service is destroyed, after it has joined or
detached every service thread. The status thread can snapshot a due periodic
round before or after the session thread accounts teardown. If a due periodic
round takes its snapshot after the shutdown detach was counted, that periodic
sample can carry it. The final sample then carries zero. The two sum to one.
`mev-host/tests/final_metrics.rs` covers both cases.

## Shutdown waits at most 2 s for MEV

The whole MEV teardown has one deadline of 2 s. It covers retired sessions that
are still held and service threads that have not exited. MEV stops waiting for
them by then.

The deadline covers MEV's own waits. It does not cover a logger that never
returns, or the destructor of a callback supplied to the host. Such a destructor
must not block, because it runs on whichever thread releases the callback last,
which can be the validator's shutdown thread.

The 2 s count from the first request to stop. Later requests, including the drop
of the service, do not restart them. The replay exit flag carries no time of its
own, so for that flag they count from when a service thread first sees it. Both
service threads look for it. If both are stuck, the count starts with the next
direct request.

| Field | Final sample | Other samples |
| --- | --- | --- |
| `shutdown_incomplete` | `true` if a pin is outstanding or a thread was detached | `false` |
| `shutdown_outstanding_pins` | the pins still outstanding | 0 |
| `shutdown_detached_threads` | the service threads that had not exited and were detached | 0 |
| `shutdown_elapsed_ns` | nanoseconds from the first request to the moment the sample is written | 0 |

Once the service has started, destroying it writes exactly one final sample,
however far its threads have got. A process that exits without destroying the
service writes none. The shutdown does not flush the metrics queue, so a final
sample that was written is not certain to be delivered.

### An incomplete shutdown leaves the host installed

After a complete shutdown the MEV host is uninstalled, and `mevStatus` reports
`configured` false. If the final sample has `shutdown_incomplete` `true`, the
stopped host stays installed instead. `mevStatus` then reports `configured`
true and `attached` false, and its JSON does not say why. The reason is in the
final sample and in the errors logged below. This does not depend on the sample
being logged or delivered, and it stays so if the pins are released or the
threads exit later.

The next MEV service started in the same process replaces that host. A service
that is running or still shutting down is not replaced.

The session thread closes its listener as the first step of its shutdown, so
with only pins outstanding the socket path is free at once. A session thread
that is stuck before that step still has its listener, even once detached.
Until it gets there, a new service on the same socket path fails to start
accepting:

```text
MEV host: socket path /run/mev/validator.sock is in use
```

The socket is left as it is, and the start can be repeated. The socket
directory is locked only while a socket is created or removed.

### The final sample describes the moment it is written

The final sample is read after the shutdown has logged its errors, just before
it logs the overrun warning and submits the sample. That can be well after the
deadline if the service is destroyed late or a thread is slow to start or stop.
`shutdown_incomplete` is `true` exactly when `shutdown_outstanding_pins` or
`shutdown_detached_threads` is above 0.

The pins are counted first, then the elapsed time and the counters are read. A
pin released before the count starts is not counted. If the count is 0, the taps
of every former holder are in the sample. The count looks at one object after
another, so a pin released while it runs may or may not be counted. A sample
with pins above 0 can still contain the taps of a holder that let go during the
reading.

A late shutdown is therefore not by itself incomplete. If a publisher releases
its pin after the deadline but before the count, the pin is not counted and its
taps are in the sample. A thread that exits after the deadline but
before the shutdown looks at it for the last time is joined and not counted as
detached. Such a sample has `shutdown_incomplete` `false` and a
`shutdown_elapsed_ns` above 2000000000.

`status_late_max_ns` and `status_late_ticks` are 0 in the final sample if the
status thread had not finished its loop. The status thread writes nothing after
the final sample, even if it resumes.

A final sample written more than 2 s after the first request comes with one
warning that carries the same number. Taking exactly 2 s does not.

```text
mev host: shutdown overran its 2 s deadline: shutdown_elapsed_ns=2134000000
```

### Pins are references still held

A pin is one reference, held outside the host's own bookkeeping, to something a
session needs. It does not count threads. One publisher in an ordinary tap
holds one pin, and a publisher that also holds an older filter of that session
holds two. A status thread stuck in the validator's status source holds one,
because it holds the session during that call.

The validator logs one error for each generation still pinned at the deadline.

```text
mev host: shutdown deadline passed with generation 3 still pinned: pins=4 session=1 superseded_filter=1 current_filter=0 mapping=2 r_retained=true
```

| Part | References counted |
| --- | --- |
| `session` | to the session |
| `superseded_filter` | to a filter that a Subscribe replaced |
| `current_filter` | to the last filter, once its session is gone |
| `mapping` | to the shared memory, beyond those the session holds itself |

`pins` is the sum of the four. While a session is held, references to its last
filter are covered by the session's pins. The counts are read one object at a
time.

`r_retained` is `true` when the generation's shared memory stays mapped until
the process exits. It is `false` when only a filter is still held, and the
memory is released as usual.

These errors describe the deadline. `shutdown_outstanding_pins` is counted again
for the final sample, so it can be lower than the sum of the logged `pins`. An error followed by a sample with `shutdown_incomplete` `false` means
that every holder let go in between. Whatever was pinned at the deadline stays in
memory until the process exits, even after it is released. Taps recorded after
the final sample appear in no sample.

### Detached threads are named

A service thread that has not exited when the shutdown stops waiting is left
running and named in an error. There is one such error for each thread counted
in `shutdown_detached_threads`. `pins` here is the number outstanding over all
generations when the threads were detached. The final sample counts again later,
so its `shutdown_outstanding_pins` can be lower.

```text
mev host: shutdown: thread mevStatus not finished at the deadline, detached; pins=0
```

A thread can be named although nothing is wrong with it, if it was still
finishing when the deadline passed. That can happen to the session thread when
pins are held, because it stops waiting for them at the same deadline. All
errors are logged before the final sample.

The status thread releases the validator's status source as it exits, whatever
asked it to stop. If that destroys the source and the destructor is still
running at the deadline, the shutdown detaches the thread.

A detached session thread can leave the control socket in place until the
process exits.

## Ring-lock fields

The locks of rings 2 and 3 are tried and never waited for.

| Field | Counts |
| --- | --- |
| `ring2_try_lock_misses` | matching accounts lost, 100 µs budget |
| `ring3_try_lock_misses` | events lost, 100 µs budget |
| `ring2_validator_hold_max_ns`, `ring2_validator_hold_over_1us`, `ring2_validator_hold_count` | validator threads on ring 2 |
| `ring2_service_hold_max_ns`, `ring2_service_hold_over_1us`, `ring2_service_hold_count` | always zero, no service thread locks ring 2 |
| `ring3_validator_hold_max_ns`, `ring3_validator_hold_over_1us`, `ring3_validator_hold_count` | validator threads on ring 3 |
| `ring3_service_hold_max_ns`, `ring3_service_hold_over_1us`, `ring3_service_hold_count` | the session thread on ring 3 |

`mevStatus` carries the same fourteen in camelCase (`ring2TryLockMisses`,
`ring3ServiceHoldOver1us`, `ring3ValidatorHoldCount`). The largest `max_ns`
over completed intervals excludes the interval in progress.

`hold_count` is the denominator of `hold_over_1us`. It counts every
acquisition once. A ring-2 batch of several records is one hold, and so is a
hold that published nothing or whose clock reading failed. A missed try, a
refused hook and a store with no matching account count none. The share of
long holds is `hold_over_1us / hold_count`. Totals are exact once publishers
are quiet. Within one interval a hold released during the snapshot can land
in one field now and in the other in the next interval.

A budget runs from the start of the publishing call. It bounds the retries.
A clock sample taken just before each retry decides whether the retry is
made, and the thread can be descheduled and resume later than the budget.
The spin is tap time. A
caller that publishes several events in a row can spend it once per event.
Each miss also counts in `dropped_events_contention` (`LOSS` cause 3), which
also includes stores refused for hook re-entry. A refused hook tries no lock.

A hold runs from the clock sample just before the winning attempt to a
sample just after release. Failed attempts and the wake fall outside it.
Preemption between the samples is included, so a hold is an upper estimate.
`over_1us` means strictly above 1,000 ns. Every record of a ring-2 batch
carries the first sample as `publish_ns`, so ring-2 transit time includes
the rest of the batch.

On ring 2 the retry budget and the tap charge start when the stock store has
returned, so they include preparing a sole matching account, while hold and
transit time still start at the sample before the winning attempt. The totals
of a ring-2 batch are counted after the lock is released and before the wake,
so they can appear together.

## Large stores lengthen the ring-2 hold

The positions of up to 64 matching accounts of a store are noted before the
ring-2 lock is taken, and only those accounts are read while it is held. A
store with more matches is scanned under the lock, so its hold grows with the
length of the store. A competing store that exhausts its budget meanwhile
loses its records and counts them in `ring2_try_lock_misses`.

`ring2_match_index_overflow_stores` (`ring2MatchIndexOverflowStores` in
`mevStatus`) counts these stores, one each however many accounts they match.
A store counts whether it then publishes, misses the lock or finds its
session gone.

## Service holds on ring 3

The session thread tries ring 3 once for `SUBSCRIPTION_ACTIVE`. A full ring
records a service hold and owes a wake. It consumes no sequence and counts
no dropped record. A busy lock records no hold and no contention loss. Both
are retried on the next round.

## Feed memory policy

By default the validator binds the feed's shared memory to the NUMA nodes it
may use, but only while it runs under the default memory policy. This covers
region V when the host starts and each runner's region R when that session is
created. The creating thread first reads its own policy (`get_mempolicy`
without flags). Under the default policy the node list comes from
`get_mempolicy(MPOL_F_MEMS_ALLOWED)` and is applied with `mbind(MPOL_BIND)`
without `MPOL_F_NUMA_BALANCING`. Nothing is migrated and no thread's policy
changes. Pages are still placed by first touch, on one of those nodes, and
automatic NUMA balancing no longer scans the region or moves its pages.
Placement is as without the binding; only the scanning stops. No privilege
is needed.

A validator started under a policy of its own, for example by `numactl
--membind` or `--interleave`, or with `MPOL_F_NUMA_BALANCING`, keeps it: the
feed binds nothing and its pages follow that policy, as with the opt-out.
`mevStatus` reports `inherited`. Binding over all allowed nodes instead would
override a narrower policy and could place the feed on other nodes.

What the validator does with a region is decided before it is mapped. Only a
region that is to be bound is mapped inaccessible (`PROT_NONE`), bound, and
then made readable or writable with `mprotect`, before its pages are touched,
allocated or locked. So no page is placed before the binding, also in a
process that called `mlockall(MCL_FUTURE)`, which would otherwise populate a
shared mapping inside `mmap`. Every other region (the policy turned off, an
inherited policy, a refused query) is mapped with its protection directly, as
upstream.

`--mev-disable-feed-numa-policy` turns this off, and then neither a policy call
nor an `mprotect` of the feed is made: V and R are mapped as upstream and
follow whatever policy the validator inherited. It is the escape hatch for a
host whose syscall filter refuses any of these calls. A refused call never
fails startup or a session, and never makes V give up huge pages. The region
is used as it would be without the policy.

The system calls of the feed memory policy, and what a refusal does:

| Call | When | Refused |
| --- | --- | --- |
| `get_mempolicy` (no flags) | each region, unless turned off | the region is mapped directly; `refused` with the errno, `notSupported` for `ENOSYS` |
| `get_mempolicy(MPOL_F_MEMS_ALLOWED)` | each region, under the default policy | as above; an empty node list is `refused` with `EINVAL` |
| `mbind(MPOL_BIND)` | each region to be bound | the attempt and its file are dropped and the region is made directly on a new file; `refused` with the errno, `notSupported` for `ENOSYS` |
| `mprotect` | each region that was bound | as for `mbind`, but always `refused` with the errno, also for `ENOSYS`, since `mprotect` is not a memory policy call |

A region made again after a refused `mbind` or `mprotect` uses a new file
because a memory policy set on a file can outlive the mapping it was set
through. Each region is attempted on its own: a refusal on one does not skip
the policy on the next.

`mevStatus` reports the outcome:

| `feedNumaPolicy` | `feedNumaPolicyErrno` | Meaning |
| --- | --- | --- |
| `off` | `null` | turned off by the flag |
| `applied` | `null` | V and every R created so far are bound |
| `inherited` | `null` | V or an R kept the validator's own memory policy; not an error, never logged |
| `refused` | the errno | a call was refused, for example `EPERM` (1) under a container's seccomp profile |
| `notSupported` | `ENOSYS` (38 on x86_64 and aarch64) | the kernel has no memory policy calls |
| `null` | `null` | no MEV host is installed |

Every region is bound on its own when it is created. The status reports the
first region that could not be bound, and keeps reporting it for the lifetime
of the host, even if later regions are bound normally. If only the R of one
session was refused, `mevStatus` therefore shows `refused` with that errno
until the validator restarts, while the R of later sessions may be bound. Only
that first failure is logged, once per host, naming V or the generation of the
R, under the `solana_mev_host` target:

```text
mev host: feed memory policy not applied to R of generation 3 (errno 1); that region is used without it; first failure only
```

A failure takes precedence over `inherited`. Without one, `inherited` is
reported from the first region that kept its creator's policy, for the
lifetime of the host. V is created by the thread that starts the host and each
R by the session thread. Both normally have the validator's policy, so either
every region inherits or none does. If a process sets different policies on
those threads, V may be bound while a later R inherits, or the reverse. Each
region keeps its own outcome, and the status reads `inherited` from the first
region that inherited on. So `inherited` means at least one region kept its
creator's policy, not that all did. `applied` means every region so far was
bound.

## Service windows (the validator's default tap-share budget)

The validator builds its host with `Host::new_validator`. Where 128-bit
compare-and-swap is lock-free on the host (detected once, at startup), that
host has service windows: the budget below, and the windowed `TX_COMMIT`
route of the next section. This is the default on every supported host and
there is no switch to turn it off. The share is the configured one
(`tap_share_ppm` of `tap_share_window_ns`, 2% by default), as on a stock
host. The windows capability (`HostStatus` does not carry it) is recorded in
benchmark metadata, not in `mevStatus`.

Where it is not lock-free, the validator logs once, under the
`solana_mev_host` target, that it uses the stock per-thread budget and the
staged `TX_COMMIT` route, and builds a stock host: the 2% rule is the same,
enforced per thread over its last five `tap_share_window_ns` windows with
direct accounting of every tap. There is no lock-based fallback of
the windows themselves. Any other construction error fails startup as
before. `Host::new`, the explicit legacy constructor, always builds a stock
host.

- **Epochs.** The status thread owns the epochs. Epoch 1 opens when the host
  is built. Each round, the thread closes the open epoch once its service
  clock is at least `tap_share_window_ns` past the epoch's start. The epoch
  ends at a reading taken after its last cell is closed, and the next epoch
  starts there. Epochs tile time with no gaps, are never shorter than the
  window, and are longer when a round runs late. Their bounds are used for
  reports and to schedule the next close, never to set an allowance. A round
  that is not due only compares one local deadline. Attaching a session never
  opens an epoch.
- **Cells and their windows.** Each session generation has a ledger with one
  cell per statistics slot and one shared overflow cell. To close an epoch,
  the status thread reads the service clock, then swaps each cell's spend
  out in turn and reads the clock again right after each swap. Every swap is
  therefore between two readings. The one after it ends the cell's window;
  the one before it starts the cell's next window. A cell's window length
  `L` runs from its start to its end, so it always covers the whole time in
  which its spend was charged. A close that is delayed or preempted at any
  point can only lengthen an allowance, never cause a crossing. In return,
  successive windows of a cell overlap by the time between the two readings:
  one clock read, unless the status thread is preempted there. After a long
  preemption, a spend slightly over budget can pass. The cells of a ledger
  registered during an epoch start at that epoch's start.
- **Charges.** Each publishing thread keeps one running sum per generation
  and epoch. Every kind of tap adds to it: generic taps, `BANK_EVENT`, a
  standalone store's matching interval and its post-store interval. The sum is
  the thread's, but the limit is judged per cell, below. Only a stock host
  judges each thread on its own. A tap is charged whole to
  the epoch it read on entry. If that epoch closed while the tap ran, the
  charge carries whole into the next epoch, once. It is never split.
  Threads that share the overflow statistics slot share one cell and
  record the largest of their running sums, never their total.
- **Over the limit.** A cell is judged over its last five closed windows
  ([DESIGN.md](DESIGN.md)), at each close but the one
  [after a suspicion](#a-suspicion-is-checked-before-a-detach). It is over budget when `S · 1e6 > ppm · T`, with `S`
  the sum of its five spends and `T` the sum of its five window lengths,
  computed exactly in integers. A window from before the session counts as no
  spend over `tap_share_window_ns`. Exactly 2% is within budget. A ledger
  is over when any of its cells is. From sampled calls that is a suspicion;
  from exactly timed windows it is a crossing, which detaches.
- **What that allows.** At 2%, five windows of exactly 1 s allow 100 ms. If
  four are empty, 10% of the fifth passes and more crosses. Actual lengths vary,
  and that percentage with them: one window of 5 s and four of 1 s allow 180 ms,
  which is 3.6% of the long one or 18% of a short one. A steady share just above
  2% is over after about five windows. An interruption of a thread inside a tap
  is charged as it is, or 64 times in a weighted sample, so there 1 ms counts as
  64 ms. That can raise a suspicion but not detach. A thread that is otherwise
  well below the limit is not detached for one interruption of some
  milliseconds in an exactly timed call either.
- **A cell is not always one thread.** Threads that share the overflow cell, or
  that use one slot one after the other, are judged together: each window
  holds its largest spender, and those can be different threads. Such a cell
  can then be over although no thread alone spent more than the limit over the
  five windows. A new thread in a slot that another used during the same
  session starts with that slot's last windows, not with empty ones. A thread
  that has had its slot to itself for five windows is not affected.
- **Detach.** On its first crossing, in an exactly timed window, a ledger posts a `Budget` detach only
  if it belongs to the session that is live when the epoch closes, and the
  detach names that session's generation. It is counted in
  [`detach_budget_tap_share`](#budget-detaches-name-their-cause), and the log
  has the share of the five windows. A session starts with no history of the
  one before it. A replaced generation's ledger
  is still assessed, because taps that still pin it keep charging it, but
  it never detaches its successor. Once no session holds it, it gets one
  last assessment, marked released, and is then dropped. A ledger left
  behind by an admission that failed after registration also gets one
  released assessment with peak 0. It can repeat a later session's
  generation, but it never posts a detach.
- **`max_thread_window_tap_ns`.** On a host with service windows (the
  validator's default) this is the largest spend of any one cell over the
  epochs fully closed since the previous datapoint, in raw nanoseconds. It
  is never scaled to the window.
- **`max_thread_tap_share_ppm`.** On a host with service windows this is
  the largest `spend · 1e6 / L` of any one cell over the same epochs, each
  cell against its own window. Because `L` is never too short, the figure
  is at most the charged spend's true share; the two differ noticeably only
  when the close was preempted. It is a separate maximum: it can come from a
  different cell or a different epoch than `max_thread_window_tap_ns`, so
  dividing one field by the other gives no window length.
- **Open epoch.** Neither maximum includes the open epoch. If no epoch
  closed in a period, both read 0. The final sample takes whatever the
  periodic samples left, exactly once. The partial epoch open at shutdown
  is never reported and never detaches.
- **Per-slot `max_window_tap_ns`.** This stock per-slot maximum is not
  written on a host with service windows and reads 0.
- **Mode and host must match.** Modes 1 to 4 charge the stock budget, so
  they return no tap on a host with service windows. The windowed modes
  return no tap on a stock host; the validator's dispatch never asks for
  one there. A dev build counts both kinds of refusal in
  `service_window_mode_refusals`.

### A suspicion is checked before a detach

Beyond the first 64 calls of an epoch, `TX_COMMIT` calls are
[sampled](#windowed-tx_commit-publishertx_tap_windowed): one of 64 is timed
before its match and counts 64 times. The share that results is an estimate, so
it never ends a session by itself ([DESIGN.md](DESIGN.md)). On a host with service
windows:

1. **Suspicion.** When a ledger is over the limit at the close of epoch `e`, the
   session stays. Epoch `e + 1` is already open, stays sampled and is not judged.
2. **Check.** In the five epochs from `e + 2` on, every attached call is timed
   from its first to its last stamp and counts once. A call that began in a
   sampled epoch can end in one of them, however late. If it was one of the
   first 63 of its epoch it counts once there too; otherwise, so also if it was
   the weighted one, it counts as nothing. The ledger is judged at each of the five closes. Windows before the
   first of them count as no spend over `tap_share_window_ns`.
3. **Outcome.** Over the limit in one of them: the crossing detaches. A share
   above 10% does so at the first (with windows of equal length; exactly 10% is
   exactly 2% of five, which passes), one just above 2% at the fifth. Otherwise
   the ledger is sampled again from epoch `e + 7` on, without history, and can
   be suspected again.

With thousands of evenly costly calls per second, and no check already running
when they start, a true 2.5% is detached within twelve windows of its start and
12% within four. A check that was running can end just before such a load has
filled enough of its windows; the next suspicion then starts another. Until a suspicion is
raised the budget remains an estimate: a few long calls per second can pass
unseen while no timed call is among them. Exact timing costs its clock reads
only during a check. A new session starts sampled and without history, whatever
the one before it was in.

| `mev-feed` | Meaning |
| --- | --- |
| `tap_share_suspicions` | suspicions of the live session, since the previous datapoint |
| `tap_share_confirmed` | those whose check found the limit exceeded too, so that the detach was requested, since the previous datapoint; normally one `detach_budget_tap_share` follows, unless the session ends for something else first |
| `live_tap_share_ppm` | the five-window share that the attached session was last judged at, as it stands: that of its cell that was over, otherwise of its largest, rounded down |
| `live_tap_share_exact` | whether that share is of exactly timed windows (and empty ones before them) rather than sampled ones |

In the epoch that is not judged, the last two keep the share of the suspicion.
They are 0 and `false` without a session and before its first close, and so
normally in the final datapoint. On a stock host all four stay 0 and `false`:
it times every call and has nothing to check. Suspicions without a
confirmation are harmless. They say that single calls were interrupted, or that
the load is close to the limit.

On a stock host (the validator's fallback without a lock-free 128-bit
compare-and-swap, or any host built by `Host::new`) the two peak fields keep
their stock meaning: `max_thread_window_tap_ns` is the largest spend one
publisher's own budget recorded in one of its windows during the period
(from the per-slot `max_window_tap_ns`), and `max_thread_tap_share_ppm` is
that spend over the nominal `tap_share_window_ns`.

A stock host judges each thread over its last five windows, counting those from
before the thread's first charge to the session as no spend. Only the thread's
own timed taps close its windows: there is no timer. A thread that goes over
the limit and then taps no more, or makes only unsampled calls that select
nothing, is not detached until its next timed tap. Such an unsampled miss adds
no charge to the budget and closes no window, but it is still filtered and
counted in `taps`. The validator's stock route has no such calls: it times every
tap, so there is nothing to [check](#a-suspicion-is-checked-before-a-detach)
before a detach. The sampled stock modes, which only benchmarks use, are not
covered by that check, and their estimate can still detach.

### Memory per validator thread, MEV on or off

The publisher's static thread-local storage (`mev_host::global::LOCAL`) is
568 bytes per thread in the release validator with the check of a suspicion
([DESIGN.md](DESIGN.md)). Every thread of the process reserves
it, also without `--mev-socket`. These are sizes of one symbol in release
builds for x86_64 on one host. They depend on the compiler and the target, and
resident memory was not measured.

### Windowed `TX_COMMIT` (`Publisher::TX_TAP_WINDOWED`)

The validator's bank hook (`publish_commits`) takes this route whenever its
thread's publisher charges service windows, decided once at the publisher's
construction; otherwise it takes the staged loop on an ordinary tap,
unchanged. A commit call of more than 256 transactions takes the staged loop
on the same windowed tap, after the same sampled decision, and is counted
once in `tx_commit_plan_fallback_calls_total`. The records are the staged
route's byte for byte outside `publish_ns` and `commit_seq`.

- **Exact calls first.** In each epoch, each publisher charges its first 64
  attached calls exactly: the prefix up to the decision at weight 1. The
  epoch is the one the call reads on entry, and the 64 restart when a call
  first sees a new epoch. A session replaced within an epoch does not
  restart them.
- **Only exact calls during a check.** In an epoch
  [timed exactly](#a-suspicion-is-checked-before-a-detach) for the attached
  session, every call is charged like those first 64, however many there are. If
  that session is replaced within the epoch, its successor's calls start with
  64 exact ones.
- **Then one sample per block.** Later calls come in blocks of 64. A
  block's first call draws one offset from the publisher's seed and
  lifetime draw count. The call at that offset charges its prefix at
  weight 64, and the block's other calls charge no prefix and stamp none.
  A block cut short by the next epoch still used its draw.
- **Each call is charged once.** Every attached call is counted once in
  `taps`. A call that selects records (a hit) also charges its whole
  suffix, from the decision to the end. The call charges
  `weight · prefix + suffix` as one amount to the ledger of the session it
  pinned, with the epoch-entry and carry rules above. A call with nothing
  to charge does not touch the ledger.
- **Clock reads per call.** A weighted or exact hit reads the clock 3
  times, a weighted or exact miss 2, an unsampled hit 2 and an unsampled
  miss 0.
- **Sample count.** In a sampled epoch where a publisher makes `n` attached calls,
  `min(n, 64)` are exact and the rest are in blocks. A full block has
  exactly one weighted call; a cut block has one weighted call only if its
  drawn offset was reached. Earlier figures for the old fixed-window
  sampler do not describe this route.
- **Two clocks.** Prefixes and suffixes are measured on the publisher's
  `CLOCK_MONOTONIC`. Epochs are measured on the status thread's reading of
  the same clock, taken when a round finds the epoch due. A call is placed
  by the epoch it reads, not by its stamps. So a call stamped just before a
  close can land in the next epoch, and `L` reflects when the status thread
  ran, not when publishers' calls ended.
- **Replay.** Each publisher can keep a pre-reserved log of the epoch
  changes it saw, recorded as `(epoch, attached_at, draws_at, exact)`. A change
  between exact and sampled calls within an epoch is recorded too. A full log
  only counts overflow and never allocates. With the seed, this log
  reproduces every call's weight. Call `o` after the entry with
  `attached_at = a` is exact if the entry is `exact` or `o − a < 64`. Otherwise it is at offset
  `(o − a − 64) mod 64` of the block that uses lifetime draw
  `draws_at + ⌊(o − a − 64)/64⌋`.

## MEV and BAM exclude each other

The MEV feature works only while BAM is off. Choose one:

- **Startup.** `--mev-socket` or `--mev-inject` together with `--bam-url`
  fails startup with one error that names both options and says to choose
  one. This applies to a BAM node URL and to a BAM registry URL, which
  enables BAM discovery. A bare or blank `--bam-url` disables BAM, as before,
  and is allowed. Without a BAM URL, `--mev-inject` without `--mev-socket`
  fails with `--mev-inject requires --mev-socket`; with one, the conflict is
  reported instead. A validator started without MEV options runs BAM
  exactly as before.
- **`setBamUrl` (and `agave-validator set-bam-config`).** While the validator
  has MEV configured, or while any MEV host is installed in the process
  (including a stopped one whose shutdown was incomplete), setting a URL is
  refused with `BAM conflicts with the MEV feature (--mev-socket) ...`.
  `--enable-scheduler-bindings` also excludes BAM. When both options are set,
  one error names both. Disable both options and restart to set a URL. A
  refusal changes nothing. Clearing the URL (null, empty or blank) is always
  allowed.
- **BAM discovery** selects no node while an MEV host is installed. It logs
  the refusal once and tries again each poll. It never reports a selection
  it did not make.
- **The feed.** The MEV service does not install or start accepting while
  the validator's BAM URL is set. As defence in depth, a runner that becomes
  ready while the URL is set is not attached. It receives `Detach`
  `Administrative`, and the session already in place, if any, stays. The
  refusal is logged once until a runner is next attached. If
  [the operator log](#the-hosts-operator-log) leaves the line out, the next
  refusal tries again. Every refusal counts toward the attach back-off like
  any other short attempt. Once the URL is cleared, a
  runner can attach again through the normal admission, rate limit and
  back-off.
- **`mevStatus`** reports `bamExcluded: true` while this validator refuses a
  BAM URL because of MEV: it was started with MEV (also before the host is
  installed and after it is removed), or an MEV host is installed in the
  process. It does not cover scheduler bindings. When only those are enabled,
  it is `false`, but `setBamUrl` still refuses a URL. `configured` still means
  that a host is installed.

The exclusion is enforced for the supported paths: the `agave-validator`
command, which runs one validator per process, the admin RPC and BAM
discovery. An embedded validator that establishes its own BAM session is
outside the scope of this exclusion. The embedding program must keep MEV off
while it uses such a session. Installing the MEV host does not end a BAM
session that an embedded validator has already established.

BAM-only tests, such as `solana-core --test bam_connection`, run without
MEV. A failure there is judged against the upstream tag unless its stack
reaches MEV code ([DESIGN.md](DESIGN.md)).

## Query channel

The module asks the validator for accounts (`GetAccounts`), for the banks
(`GetBanks`) and, from protocol 1.2, for what banks stored for given owner
programs (`GetChangedAccounts`). The `mevQuery` thread answers. It counts:

| `mev-feed`, since the previous sample | `mevStatus`, since the host started | Counts |
| --- | --- | --- |
| `query_get_accounts` | `queryGetAccounts` | `GetAccounts` requests taken from the request ring |
| `query_get_banks` | `queryGetBanks` | `GetBanks` requests taken |
| `query_get_changed_accounts` | `queryGetChangedAccounts` | `GetChangedAccounts` requests taken |
| `query_records` | `queryRecords` | reply records published; one reply can be several |
| `query_aborted` | `queryAborted` | replies that ended as `ABORTED` |
| `query_bank_not_found` | `queryBankNotFound` | `GetAccounts` replies for a bank the validator does not have |
| `query_bank_passed` | `queryBankPassed` | `GetAccounts` replies for a bank that the root passed during the read |
| `query_not_available` | `queryNotAvailable` | `GetChangedAccounts` replies that were `NOT_AVAILABLE` |
| `query_read_bytes` | `queryReadBytes` | bytes of account data read for `GetAccounts` |
| `query_changed_accounts` | `queryChangedAccounts` | accounts listed in `GetChangedAccounts` replies |
| `query_request_losses` | `queryRequestLosses` | times the request ring reported requests lost before they were read |
| `query_faults` | `queryFaults` | sessions ended for what was on the request ring |

A request is counted when it is taken, so a reply still being written is in
no reply counter yet. The interval deltas are taken when the datapoint is
written, the same way as the other deltas.

- **`query_aborted`** grows when the module does not read its replies (a
  record waits for room in the reply ring for a limited time), when a
  `GetAccounts` goes over the read budget, and when the reply ring stays
  full during a `GetChangedAccounts`. That request holds the banks' write
  caches while it is answered, so the validator lets go of them after
  500 ms whatever the module does, and ends the reply as `ABORTED`. A module
  that sees `ABORTED` has no complete list and reads its accounts again as
  it does after a loss. A `LOSS` on the reply ring while a reply is open
  has the same meaning for the module, for every kind of request, but is
  not in this counter: the validator does not see it.
- **`query_not_available`** is the normal answer when a module asks for
  changes from a slot the validator can no longer list completely: a rooted
  bank above that slot may already have left the write cache. The module
  then reads its accounts again with `GetAccounts`. A steady rate means the
  module asks too late, or for too old a slot.
- **`query_faults`** is followed by a detach with the reason `protocol`. A
  `GetChangedAccounts` in a session below protocol 1.2 is one such fault;
  the runner does not send it there (see below).

The runner's periodic stats line ends its counters with
`query=[sent:N dropped:N invalid:N unavailable:N]`: requests of the module
that the runner put on the request ring, that found the ring full
(`MEV_DROPPED`), that were malformed (`MEV_INVALID`), and that the session's
protocol version does not have (`MEV_UNAVAILABLE`, nothing is sent).
`unavailable` above zero means the validator is older than the module's
requests: the module falls back to what the session has.

## Caught up, and the module's pool cache

The runner's stats line has `caught_up=N`: `CAUGHT_UP` records it delivered
([feed-format.md](feed-format.md#312-caught_up-kind-12-32-bytes)), at most one per millisecond, after a pass that took every ring
to its end. They are in neither `completed_records` nor `completed_losses`.
`caught_up_age_ms=N` is the age of the last one: the time now less the time up
to which the module has been given everything, `-` before the first. On a
healthy feed it is the time since the last record, so it also grows while
nothing is published. If it grows while `completed_records` grows too, the
module does not keep up: the rings are never emptied, records will be lost
(`dropped`), and a module with a pool cache cannot move its last complete slot
(`l_age_s` grows with it).
A validator built before the record's clock word existed gets `caught_up=0`
for good.

In the example module's own stats lines two things are kept apart: what is
trusted at the tip, which is what an engine uses, and whether the whole set is
settled at the root, which the cache file needs ([DESIGN.md](DESIGN.md)).

- `tip_trusted` is the number of watched accounts that are trusted at the
  newest frozen bank, `tip_slot` that bank. They are counted at most once a
  second. An account of a program that is not subscribed counts only in the
  bank it was read from, so such accounts come and go in this number.
- `tip_ms` is how long the last read of every key took, from the attach or the
  loss to its end at the tip. The module also logs that for each read, at most once a second:
  `placeholder: keys read at the tip after attach: first_trusted_ms=N all_ms=N
  keys=N read=N slot=N`. `first_trusted_ms` is the time to the first account
  with data that is trusted at the tip, `-` if there was none. `read` is how
  many had to be asked for; the rest were trusted by then. Instead of
  `attach` the line can name `a loss`, `an activation`, `a new subscription`,
  `a rebuilt tree`, `a bank without all of its writes`, `too many keys to
  read`, `a bank that was read was dropped` or `another fork was rooted`.
- `trusted` is 1 only when nothing is outstanding and `read_owed` is 0.
  `read_owed` is 1 from an attach, a `LOSS` of account writes or a bank
  without all of its writes until the root has reached the last bank that was
  read and every key is known there. About 13 seconds are normal. It does not
  say that accounts cannot be used, nor that `l` stands still: with such banks
  now and then it can be 1 all the time while `l` follows the root.
- `reads_every_key` counts the reads of every key that were begun, and
  `reads_short` those of them that were made for banks of which not every
  write is known. A healthy module has a few after the attach and one
  or two more for each loss. If `reads_short` grows with every stats line, such banks
  come faster than a read takes. The module then reads without a pause, and
  `l` stays as far behind the root as a read takes: look at `l_age_s` and
  `l_behind`. If those stay small the state costs reads and nothing else. If
  `l_age_s` grows while `reads_short` stands still, the cause is another one.

With a `cache` argument the example module logs one more stats line,
`placeholder: pools ...`:

| Field | Meaning |
| --- | --- |
| `cache` | 1 created, 2 kept from an earlier run, 3 started empty (on request or for a header that did not match), 4 not usable: no cache this run |
| `entries`, `free_bytes` | accounts in the file, and data bytes still free |
| `added`, `updated`, `removed` | stores of a new key, of a known key, and removals, this run |
| `full`, `too_large` | stores refused for want of room, and for an account over the entry limit |
| `entries_missing` | the file's mark: 1 once a new entry could not be stored or a damaged one was dropped; stays until an empty start or a complete fill |
| `refused_new`, `unread` | new accounts the file refused (each sets the mark), and accounts found for which the module's watch list had no room (each sets the mark as well) |
| `gap` | 0 open, 1 closed, 2 incomplete: `pool set incomplete` was logged. It also stays 0 while a bank at or below the root, of which not every write is known, is not made good by a read |
| `why` | for `gap=2`: 1 no last complete slot (no file, new or emptied file), 2 the mark, 3 `NOT_AVAILABLE`, 4 three `ABORTED` replies in a row, 5 a bank that had to be asked for is gone, 6 the session has no `GetChangedAccounts`, 7 a bound of the helper (for example 8,192 banks above `l` without a `CAUGHT_UP`), 8 an account of the set could not be kept or tracked in this run (`refused_new`, `unread`, `watch_overflows`) |
| `l` | the last complete rooted slot, `-` for none |
| `l_age_s`, `l_behind` | seconds since `l` moved (or since the module opened the file), and slots from `l` to the root; `-` without `l`. A start can close a gap of about 32 rooted slots; with an older `l` it is incomplete |
| `held` | accounts found and not stored yet; they hold `l` |
| `doubt`, `doubt_full`, `doubt_reads` | accounts of the file that a record or a read shows as gone, and new ones that a record or a list brought, about which the next roots decide; accounts that found no room there (the bound is 4,096) and keep their entry until the next start reads them; requests that read accounts in doubt by key |
| `asked_from`, `asked_by_id`, `complete` | `GetChangedAccounts` requests from `l` and for one bank, and whole replies |
| `aborted`, `reply_losses`, `timeouts` | replies that ended `ABORTED`, replies cut by a `LOSS` on the reply ring, requests without a whole reply in 5 s; each is asked again |
| `sealed_clean`, `sealed_unclean` | covered banks that froze without and with a loss or truncation; the second kind is asked for by id |
| `answered` | banks a reply listed as frozen |
| `broken_chains` | roots whose parent the module did not know; healed by the next request from `l` |
| `advances`, `caught_up` | times `l` moved, and `CAUGHT_UP` records seen |
| `p`, `p_from` | while `gap=2`: the provisional slot, up to which the module has everything that changed from slot `p_from` on, and that slot, the least one of an archive that a fill can come from. `-`: there is none, or it waits for an answer to `GetBanks` |
| `p_age_s`, `p_behind` | seconds since `p` moved or began, and slots from it to the root (0 while it is above the root, where it begins) |
| `p_begun`, `p_given_up` | times it began, and times the gap above it could not be closed. Each time an archive that was good before is too old. If `p_given_up` grows, look at `dropped` of the runner and at `why` |

The module opens the file in a thread of its own, not in `mev_create`, and
subscribes when the open is done. It then logs once what it found,
`placeholder: cache ...`:
`created`, `kept`, `started empty (reason)` or `not available (reason);
running without`, then

| Field | Meaning |
| --- | --- |
| `entries`, `dropped_damaged`, `retired_older` | entries kept; slots dropped as damaged (each sets the mark); older copies of a key that a kill left behind |
| `entries_missing`, `l` | the mark and the last complete slot as the file has them after the open |
| `was_clean`, `interrupted`, `previous_writer` | whether the last writer closed the file, the step it was ended in, and its pid; `-` for a new file |
| `tmpfs` | 1 if the file is on tmpfs |
| `shred_version` | the shred version the file was made under; 0 for none |
| `dropped_l` | the last complete slot of a kept file that the open dropped because the validator states no shred version; `-` otherwise |
| `open_ms` | how long the open and the scan of the file took, in the module's own thread; the module subscribes after it |

It then logs the state of the gap whenever it changes: `pool set: gap open`,
`pool set: gap closed`, or `pool set incomplete (reason), l=...; running on`.

## Older `mevStatus` output

JSON without the twelve `query*` fields still deserializes, and they read as
0. JSON without the fourteen lock fields, `ring2MatchIndexOverflowStores`, the
four `detachBudget*` fields, `lastTapShareDetachPpm` or the three
session-release fields still deserializes. Missing fields read as 0.
JSON without `feedNumaPolicy` and `feedNumaPolicyErrno` also deserializes, and
both read as `null`, meaning not known. JSON without `bamExcluded` reads it
as `false`. JSON without `protocolVersion`, `moduleName` and `moduleVersion`
reads them as `null`.

`inherited` was added to `feedNumaPolicy` after the other values. This affects
typed clients that already parse `feedNumaPolicy` into its
four earlier values: they fail to deserialize a status that carries
`inherited`. Upgrade such clients together with the validator. Clients that
predate the field, or ignore it, still work, as do untyped JSON readers.

## Bounded market gate (`mev-gate` datapoint and `getMevGate`)

When the bounded market gate is armed or has interval activity, `mevStatus`
emits an interval `mev-gate` datapoint with these fields:

| Field | Meaning |
| --- | --- |
| `triggers_seen` | Admitted non-vote trigger transactions matching the attached module's subscribed `owner_programs` |
| `batches_split` | Banking batches where intrabatch split deferred at least one contending transaction |
| `txs_deferred_split` | Transactions deferred by intrabatch split (or counted in `dry_run`) |
| `txs_deferred_market_gate` | Transactions deferred by an active cross-batch market gate (or counted in `dry_run`) |
| `done_no_arb` | `GateDecision::DoneNoArb` fast-releases matched to active triggers |
| `pending_build` | `GateDecision::PendingBuild` deadline extensions matched to active triggers |
| `inline_injected` | Matching `require_trigger` inject requests drained inline by the holding banking worker |
| `inline_executed` | Inline inject requests returning `RequestStatus::Executed` |
| `timeouts_decision` | Waits exited at `decision_wait_us` before `PendingBuild` arrived |
| `timeouts_hard` | Waits exited at the hard `wait_us` deadline |
| `budget_bypasses` | Triggers/waits bypassed because per-slot cumulative wait reached `slot_budget_us` |
| `end_of_slot_bypasses` | Triggers/waits bypassed because remaining slot time was below `min_slot_remaining_ms` |
| `detach_bypasses` | Active waits woken and cleared immediately on module detach, replace, or shutdown |
| `wait_p50_us`, `wait_p99_us`, `wait_max_us` | Interval percentiles and maximum wait time per gated batch (microseconds) |
| `slot_wait_max_us` | Peak cumulative per-slot gate wait observed during the interval (microseconds) |

Live configuration and active gate counts are queried via admin RPC
`getMevGate` (`agave-validator get-mev-gate`) and updated atomically via
`setMevGate` (`agave-validator set-mev-gate`).
