/*
 * Module ABI of the out-of-process MEV runner.
 * Normative reference: docs/mev/module-abi.md and docs/mev/feed-format.md.
 *
 * A module is a shared library that exports the four required functions
 * declared at the end of this file, and may export the optional ones. The
 * runner loads it once per process and never unloads it (no dlclose).
 *
 * Contract
 *
 * Versions. A version is MEV_VERSION(major, minor), major in the high and
 * minor in the low 16 bits, written major.minor. mev_abi_version() returns
 * MEV_ABI_VERSION of the header the module was built with. The runner calls
 * it before it resolves any other symbol and loads the module only if the
 * module's major equals the runner's and the module's minor is not above
 * the runner's; otherwise it exits with code 4 and a message naming both
 * versions. A module built from the header before ABI 1.0 returns 1, which
 * reads as 0.1 and is refused.
 *
 * Growth. Within an ABI major, MevHost only gains fields at its end and an
 * existing field never changes its offset or meaning. In ABI major 1 the
 * table starts with abi_version (the runner's MEV_ABI_VERSION) and size (the
 * number of bytes of the table the runner filled, sizeof(MevHost) of the
 * runner's header). A module reads only the fields of its own header, never
 * beyond its own sizeof(MevHost); the version rule guarantees that they
 * exist. A module may check abi_version and size itself (same major, minor
 * not below its own, size not below its own sizeof(MevHost)) before it reads
 * anything else, and fail mev_create if they do not hold. shred_version is
 * the validator's shred version, or 0 if the validator did not state it (one
 * before control protocol 1.3).
 *
 * Lifetime. The MevHost table, its callbacks and ctx are valid for the life
 * of the runner process. A module may keep the table's contents, also on its
 * own threads.
 *
 * One instance, one session. The runner creates one module instance per
 * process and never hands an instance a second session: when its session is
 * replaced, the runner shuts down (see Shutdown) and exits with code 2. So
 * generation, identity and feed_version are constant for the life of an
 * instance; ABI major 1 guarantees this. A later runner that keeps a module
 * across sessions will do so only for a module that asks for it through a
 * new optional export, never by default.
 *
 * Feed. feed_version is the version of the record format the session
 * carries to the instance through mev_on_record. The validator states it
 * when it accepts the session and the runner hands it on unchanged; it does
 * not come from the header the module was built with. The runner attaches
 * only to a validator of feed major 1. A module may therefore see a feed
 * minor newer than the one it was written for (MEV_FEED_VERSION_1_0 is the
 * first), and must read it by the rule that follows. Within a feed major the validator only adds record kinds, flag bits,
 * TX_COMMIT extension sections, and fields after the end of a record's
 * current body. A module therefore ignores a kind it does not know, ignores
 * flag bits it does not know, treats payload bytes beyond the layout it
 * knows as absent, and never assumes a record's size: it reads len.
 *
 * Optional exports are resolved by name; their absence is not an error.
 * mev_module_info names the module for the operator: the runner calls it
 * once, after the version check and before mev_create, and must be able to
 * call it from any thread at any time; it does not call the host. Each
 * (pointer, length) pair follows the pointer rule below and points at bytes
 * that stay valid and unchanged for the life of the process (string
 * literals, for example). The runner reads at most the first 64 bytes of
 * each, shows every byte outside printable ASCII (0x20 to 0x7E) as '?', and
 * logs both at load and in its stats lines; a NULL pointer with a non-zero
 * length is shown as unavailable.
 *
 * Pointers. Every (pointer, length) pair, in either direction, is either
 * length 0 (the pointer is then ignored and may be NULL) or a non-null
 * pointer to that many readable bytes that stay valid and unmodified for the
 * duration of the call. A length never exceeds PTRDIFF_MAX. host must be
 * aligned for MevHost and none of its callbacks may be NULL.
 *
 * Threads. inject and query may be called from any module thread; the runner
 * serialises its ring writers. subscribe is a cold path. mev_on_record is
 * called on the feed thread, one call at a time, never concurrently with
 * mev_destroy; payload is valid during the call only. mev_destroy is called
 * at most once for a pointer mev_create returned.
 *
 * Shutdown. An orderly shutdown ends the mev_on_record calls, closes the
 * host and then calls mev_destroy. Closing refuses new host calls and waits
 * for the calls that were already inside a callback. One supervisor timer
 * of about two seconds covers the outstanding mev_on_record call, the
 * admitted host calls and mev_destroy. If a stop is pending during
 * mev_create, the timer may already be running then. If it expires before
 * mev_destroy is entered, the process exits without calling mev_destroy.
 * If it expires while mev_destroy runs, the process exits before
 * mev_destroy returns. Return promptly from mev_create, mev_on_record and
 * mev_destroy. Do not rely on any particular time allowance. A module that
 * needs durable state must persist it on its own threads during operation.
 *
 * Subscriptions. A subscription replaces the whole filter. MEV_OK from
 * subscribe means accepted, not applied: an accepted subscription is applied
 * unless a newer one is accepted first or the session ends. The runner keeps
 * at most one that it has not sent yet, a newer one takes its place, and it
 * sends at most one per 100 ms. So a module waits for the
 * SUBSCRIPTION_ACTIVE record with its newest sub_version and must not expect
 * one for each version. subscribe does not return MEV_DROPPED. MEV_INVALID
 * changes nothing: what was accepted before stays accepted. Of two calls at
 * the same time either may count as the newer one, so a module that
 * subscribes from several threads orders its calls itself.
 *
 * The module stops and joins its own threads before mev_destroy returns.
 * Once the host has closed, so at the latest once mev_destroy has been
 * entered, inject, subscribe, query and gate_decision return MEV_CLOSED, log
 * does nothing and now_ns keeps returning the monotonic clock; none of them
 * touches shared memory, so a stray call is harmless.
 *
 * Failure. A NULL return from mev_create means initialisation failed; the
 * runner skips mev_destroy. It normally exits with code 4. If a stop was
 * already requested during creation, for example by SIGTERM or detach, that
 * stop determines the exit code. A module must not unwind or longjmp across
 * these functions.
 */
#ifndef MEV_MODULE_H
#define MEV_MODULE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Versions: major in the high, minor in the low 16 bits. Unsigned integer
 * constant expressions without casts, so they also work in #if. */
#define MEV_VERSION(major, minor) \
    ((((major) & 0xFFFFu) << 16) | ((minor) & 0xFFFFu))
#define MEV_VERSION_MAJOR(version) (((version) >> 16) & 0xFFFFu)
#define MEV_VERSION_MINOR(version) ((version) & 0xFFFFu)

#define MEV_ABI_MAJOR 1u
#define MEV_ABI_MINOR 2u
#define MEV_ABI_VERSION MEV_VERSION(MEV_ABI_MAJOR, MEV_ABI_MINOR)

/* Feed format 1.0, the first value of MevHost.feed_version. */
#define MEV_FEED_VERSION_1_0 MEV_VERSION(1u, 0u)

/* MevHost.capabilities bits (ABI >= 1.1, host->size >= 112). Bits 2..63 are
 * reserved and 0. */
#define MEV_HOST_CAP_INJECT (UINT64_C(1) << 0)
/* ABI >= 1.2 (host->size >= 120): bounded market-gate signaling via
 * MevHost.gate_decision is supported by this session. */
#define MEV_HOST_CAP_GATE (UINT64_C(1) << 1)

/* GateDecision.decision values passed in the 88-byte body of gate_decision. */
#define MEV_GATE_DECISION_DONE_NO_ARB 0u
#define MEV_GATE_DECISION_PENDING_BUILD 1u
#define MEV_GATE_DECISION_BODY_BYTES 88u

/* Return values of inject, subscribe and query. subscribe does not return
 * MEV_DROPPED. */
#define MEV_OK 0           /* accepted */
#define MEV_DROPPED (-1)   /* inject and query only: dropped, ring full */
#define MEV_INVALID (-2)   /* invalid argument */
#define MEV_CLOSED (-3)    /* closed: the host does not take this call */
/* inject and query: the request is valid, but the validator of this session
 * does not serve it (--mev-inject disabled or control protocol < 1.5 for
 * inject; a query kind that came with a later protocol minor than the
 * session's negotiated minor for query). Nothing was sent. */
#define MEV_UNAVAILABLE (-4)

/* Kinds on the query-request ring, passed to query. */
#define MEV_QUERY_GET_ACCOUNTS 1
#define MEV_QUERY_GET_BANKS 2
/* From control protocol 1.2; MEV_UNAVAILABLE against an older validator. */
#define MEV_QUERY_GET_CHANGED_ACCOUNTS 3

typedef struct MevHost {
    /* The runner's MEV_ABI_VERSION. */
    uint32_t abi_version;
    /* Bytes of this table the runner filled: its sizeof(MevHost). */
    uint32_t size;
    /* The feed version this instance receives; constant for its life. */
    uint32_t feed_version;
    /* The validator's shred version, which names the cluster and its hard
     * forks; 0 if the validator did not state it. Constant for the life of
     * the instance. */
    uint32_t shred_version;
    void* ctx;
    /* Any thread; non-blocking. req is an inject request (layout:
     * docs/mev/module-abi.md, docs/mev/feed-format.md) without a record
     * header; the module chooses request_id, strictly increasing. */
    int32_t (*inject)(void* ctx, const uint8_t* req, size_t len);
    /* Cold path. sub is the subscription header and keys (layout:
     * docs/mev/module-abi.md, docs/mev/feed-format.md) without the socket
     * envelope. MEV_OK means accepted: it is applied unless a newer one is
     * accepted first or the session ends. Wait for SUBSCRIPTION_ACTIVE with
     * the newest sub_version; there may be none for an older one. Does not
     * return MEV_DROPPED. See Subscriptions above. */
    int32_t (*subscribe)(void* ctx, const uint8_t* sub, size_t len);
    /* Any thread. kind is the request's kind on the query-request ring; the
     * reply arrives through mev_on_record. */
    int32_t (*query)(void* ctx, uint16_t kind, const uint8_t* req, size_t len);
    void (*log)(void* ctx, uint32_t level, const uint8_t* msg, size_t len);
    /* CLOCK_MONOTONIC in nanoseconds. */
    uint64_t (*now_ns)(void* ctx);
    /* Constant for the life of the instance. */
    uint64_t generation;
    uint8_t identity[32];
    /* Session capability flags (ABI >= 1.1, size >= 112); bit 0 is
     * MEV_HOST_CAP_INJECT, bit 1 (ABI >= 1.2) is MEV_HOST_CAP_GATE, bits
     * 2..63 are reserved and 0. Constant for the life of the instance. */
    uint64_t capabilities;
    /* Any thread; non-blocking (ABI >= 1.2, size >= 120). req is an 88-byte
     * GateDecision body (generation: u64, slot: u64,
     * trigger_signature: [u8; 64], decision: u8, _pad: [u8; 7]) without a
     * record header. May be NULL on hosts that do not implement it; modules
     * MUST check host->size >= 120 && (host->capabilities & MEV_HOST_CAP_GATE)
     * && host->gate_decision != NULL before calling. */
    int32_t (*gate_decision)(void* ctx, const uint8_t* req, size_t len);
} MevHost;

/* What the optional mev_module_info returns: two (pointer, length) views of
 * bytes the module owns and never changes. */
typedef struct MevModuleInfo {
    const uint8_t* name;
    size_t name_len;
    const uint8_t* version;
    size_t version_len;
} MevModuleInfo;

/* Required. Returns MEV_ABI_VERSION of the header the module was built
 * with. Called before any other export. */
uint32_t mev_abi_version(void);

/* cfg is "key=value\n" text; cfg may be NULL when cfg_len is 0. */
void* mev_create(const MevHost* host, const uint8_t* cfg, size_t cfg_len);

/* One record, on the feed thread. payload is valid during the call only. It
 * never points into shared memory: the runner passes its ring consumer's
 * private copy of the record's payload (or a private buffer holding a record
 * the runner synthesised, such as LOSS). No peer can write those bytes, and
 * they stay in place and unchanged for the whole call, also if the session
 * is replaced or a ring is cut over meanwhile. */
void mev_on_record(void* m, uint16_t kind, uint16_t flags, uint64_t seq,
                   uint32_t ring_id, const uint8_t* payload, size_t len);

void mev_destroy(void* m);

/* Optional. The module's name and version, for the operator. */
MevModuleInfo mev_module_info(void);

#if defined(__cplusplus)
#define MEV_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#define MEV_ALIGNOF(type) alignof(type)
#else
#define MEV_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#define MEV_ALIGNOF(type) _Alignof(type)
#endif

MEV_STATIC_ASSERT(sizeof(void*) == 8, "64-bit targets only");
MEV_STATIC_ASSERT(sizeof(size_t) == 8, "64-bit targets only");
MEV_STATIC_ASSERT(sizeof(int32_t (*)(void*, const uint8_t*, size_t)) == 8,
                  "function pointers are 8 bytes");
MEV_STATIC_ASSERT(MEV_ABI_VERSION == 0x00010002u, "ABI 1.2");
MEV_STATIC_ASSERT(MEV_FEED_VERSION_1_0 == 0x10000u, "feed 1.0");
MEV_STATIC_ASSERT(MEV_HOST_CAP_INJECT == 1u, "MEV_HOST_CAP_INJECT");
MEV_STATIC_ASSERT(MEV_HOST_CAP_GATE == 2u, "MEV_HOST_CAP_GATE");
MEV_STATIC_ASSERT(MEV_GATE_DECISION_DONE_NO_ARB == 0u, "MEV_GATE_DECISION_DONE_NO_ARB");
MEV_STATIC_ASSERT(MEV_GATE_DECISION_PENDING_BUILD == 1u, "MEV_GATE_DECISION_PENDING_BUILD");
MEV_STATIC_ASSERT(MEV_GATE_DECISION_BODY_BYTES == 88u, "MEV_GATE_DECISION_BODY_BYTES");
MEV_STATIC_ASSERT(offsetof(MevHost, abi_version) == 0, "MevHost.abi_version");
MEV_STATIC_ASSERT(offsetof(MevHost, size) == 4, "MevHost.size");
MEV_STATIC_ASSERT(offsetof(MevHost, feed_version) == 8, "MevHost.feed_version");
MEV_STATIC_ASSERT(offsetof(MevHost, shred_version) == 12, "MevHost.shred_version");
MEV_STATIC_ASSERT(offsetof(MevHost, ctx) == 16, "MevHost.ctx");
MEV_STATIC_ASSERT(offsetof(MevHost, inject) == 24, "MevHost.inject");
MEV_STATIC_ASSERT(offsetof(MevHost, subscribe) == 32, "MevHost.subscribe");
MEV_STATIC_ASSERT(offsetof(MevHost, query) == 40, "MevHost.query");
MEV_STATIC_ASSERT(offsetof(MevHost, log) == 48, "MevHost.log");
MEV_STATIC_ASSERT(offsetof(MevHost, now_ns) == 56, "MevHost.now_ns");
MEV_STATIC_ASSERT(offsetof(MevHost, generation) == 64, "MevHost.generation");
MEV_STATIC_ASSERT(offsetof(MevHost, identity) == 72, "MevHost.identity");
MEV_STATIC_ASSERT(offsetof(MevHost, capabilities) == 104, "MevHost.capabilities");
MEV_STATIC_ASSERT(offsetof(MevHost, gate_decision) == 112, "MevHost.gate_decision");
MEV_STATIC_ASSERT(sizeof(MevHost) == 120, "MevHost size");
MEV_STATIC_ASSERT(MEV_ALIGNOF(MevHost) == 8, "MevHost alignment");
MEV_STATIC_ASSERT(offsetof(MevModuleInfo, name) == 0, "MevModuleInfo.name");
MEV_STATIC_ASSERT(offsetof(MevModuleInfo, name_len) == 8, "MevModuleInfo.name_len");
MEV_STATIC_ASSERT(offsetof(MevModuleInfo, version) == 16, "MevModuleInfo.version");
MEV_STATIC_ASSERT(offsetof(MevModuleInfo, version_len) == 24,
                  "MevModuleInfo.version_len");
MEV_STATIC_ASSERT(sizeof(MevModuleInfo) == 32, "MevModuleInfo size");
MEV_STATIC_ASSERT(MEV_ALIGNOF(MevModuleInfo) == 8, "MevModuleInfo alignment");

#undef MEV_ALIGNOF
#undef MEV_STATIC_ASSERT

#ifdef __cplusplus
}
#endif

#endif /* MEV_MODULE_H */
