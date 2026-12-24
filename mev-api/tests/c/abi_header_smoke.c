/*
 * Compile-and-run smoke test of include/mev_module.h: a module and a host
 * written against the header alone.
 *
 *   cc -std=c11 -Wall -Wextra -Werror -pedantic -I mev-api/include \
 *      mev-api/tests/c/abi_header_smoke.c -o /tmp/mev_abi_header_smoke \
 *      && /tmp/mev_abi_header_smoke
 *
 * Exit status 0 and "mev_module.h smoke: ok" mean every check passed.
 *
 * The header alone must also compile as C++ (its own static asserts
 * included):
 *
 *   echo '#include "mev_module.h"' | c++ -x c++ -std=c++11 -Wall -Wextra \
 *      -Werror -pedantic -fsyntax-only -I mev-api/include -
 */
/* clock_gettime and CLOCK_MONOTONIC under strict -std=c11. */
#define _POSIX_C_SOURCE 200809L

#include "mev_module.h"
#include "mev_module.h" /* the include guard holds */

#include <stdio.h>
#include <string.h>
#include <time.h>

/* The version macros are preprocessor constant expressions. */
#if MEV_ABI_VERSION != 0x00010002u
#error "MEV_ABI_VERSION is not 1.2"
#endif
#if MEV_VERSION_MAJOR(MEV_ABI_VERSION) != 1 || \
    MEV_VERSION_MINOR(MEV_ABI_VERSION) != 2
#error "MEV_ABI_VERSION does not unpack to 1.2"
#endif
#if MEV_FEED_VERSION_1_0 != MEV_VERSION(1, 0)
#error "MEV_FEED_VERSION_1_0 is not 1.0"
#endif
#if MEV_HOST_CAP_INJECT != 1
#error "MEV_HOST_CAP_INJECT is not bit 0"
#endif
#if MEV_HOST_CAP_GATE != 2
#error "MEV_HOST_CAP_GATE is not bit 1"
#endif
#if MEV_GATE_DECISION_DONE_NO_ARB != 0 || MEV_GATE_DECISION_PENDING_BUILD != 1 || \
    MEV_GATE_DECISION_BODY_BYTES != 88
#error "MEV_GATE_DECISION constants mismatch"
#endif
#if MEV_VERSION(2, 7) != 0x20007u || MEV_VERSION_MAJOR(0x20007u) != 2 || \
    MEV_VERSION_MINOR(0x20007u) != 7
#error "version packing in #if"
#endif

/* Per-field layout, restated independently of the header's own asserts. */
_Static_assert(MEV_ABI_MAJOR == 1 && MEV_ABI_MINOR == 2, "abi 1.2");
_Static_assert(MEV_ABI_VERSION == 0x00010002u, "abi version");
_Static_assert(MEV_FEED_VERSION_1_0 == 0x10000u, "feed version");
_Static_assert(MEV_HOST_CAP_INJECT == 1u, "inject capability bit");
_Static_assert(MEV_HOST_CAP_GATE == 2u, "gate capability bit");
_Static_assert(MEV_GATE_DECISION_DONE_NO_ARB == 0u, "done no arb");
_Static_assert(MEV_GATE_DECISION_PENDING_BUILD == 1u, "pending build");
_Static_assert(MEV_GATE_DECISION_BODY_BYTES == 88u, "gate decision bytes");
_Static_assert(MEV_VERSION(2, 7) == 0x20007u, "packing");
_Static_assert(MEV_VERSION_MAJOR(0x20007u) == 2 &&
                   MEV_VERSION_MINOR(0x20007u) == 7,
               "unpacking");
_Static_assert(MEV_OK == 0 && MEV_DROPPED == -1 && MEV_INVALID == -2 &&
                   MEV_CLOSED == -3 && MEV_UNAVAILABLE == -4,
               "status values");
_Static_assert(MEV_QUERY_GET_ACCOUNTS == 1 && MEV_QUERY_GET_BANKS == 2 &&
                   MEV_QUERY_GET_CHANGED_ACCOUNTS == 3,
               "query kinds");
_Static_assert(sizeof(MevHost) == 120, "size");
_Static_assert(_Alignof(MevHost) == 8, "alignment");
_Static_assert(offsetof(MevHost, abi_version) == 0, "abi_version");
_Static_assert(offsetof(MevHost, size) == 4, "size field");
_Static_assert(offsetof(MevHost, feed_version) == 8, "feed_version");
_Static_assert(offsetof(MevHost, shred_version) == 12, "shred_version");
_Static_assert(offsetof(MevHost, ctx) == 16, "ctx");
_Static_assert(offsetof(MevHost, inject) == 24, "inject");
_Static_assert(offsetof(MevHost, subscribe) == 32, "subscribe");
_Static_assert(offsetof(MevHost, query) == 40, "query");
_Static_assert(offsetof(MevHost, log) == 48, "log");
_Static_assert(offsetof(MevHost, now_ns) == 56, "now_ns");
_Static_assert(offsetof(MevHost, generation) == 64, "generation");
_Static_assert(offsetof(MevHost, identity) == 72, "identity");
_Static_assert(offsetof(MevHost, capabilities) == 104, "capabilities");
_Static_assert(offsetof(MevHost, gate_decision) == 112, "gate_decision");
_Static_assert(sizeof(((MevHost*)0)->abi_version) == 4, "abi_version width");
_Static_assert(sizeof(((MevHost*)0)->size) == 4, "size width");
_Static_assert(sizeof(((MevHost*)0)->feed_version) == 4, "feed width");
_Static_assert(sizeof(((MevHost*)0)->shred_version) == 4, "shred_version width");
_Static_assert(sizeof(MevModuleInfo) == 32, "info size");
_Static_assert(_Alignof(MevModuleInfo) == 8, "info alignment");
_Static_assert(offsetof(MevModuleInfo, name) == 0, "info name");
_Static_assert(offsetof(MevModuleInfo, name_len) == 8, "info name_len");
_Static_assert(offsetof(MevModuleInfo, version) == 16, "info version");
_Static_assert(offsetof(MevModuleInfo, version_len) == 24, "info version_len");
_Static_assert(sizeof(((MevHost*)0)->ctx) == 8, "ctx width");
_Static_assert(sizeof(((MevHost*)0)->inject) == 8, "inject width");
_Static_assert(sizeof(((MevHost*)0)->subscribe) == 8, "subscribe width");
_Static_assert(sizeof(((MevHost*)0)->query) == 8, "query width");
_Static_assert(sizeof(((MevHost*)0)->log) == 8, "log width");
_Static_assert(sizeof(((MevHost*)0)->now_ns) == 8, "now_ns width");
_Static_assert(sizeof(((MevHost*)0)->generation) == 8, "generation width");
_Static_assert(sizeof(((MevHost*)0)->identity) == 32, "identity width");
_Static_assert(sizeof(((MevHost*)0)->capabilities) == 8, "capabilities width");
_Static_assert(sizeof(((MevHost*)0)->gate_decision) == 8, "gate_decision width");

/* ---- a host ---------------------------------------------------------- */

typedef struct HostState {
    int closed;
    int injects;
    int subscribes;
    int queries;
    int logs;
    int gate_decisions;
    uint16_t last_query_kind;
    size_t last_len;
    uint32_t last_level;
} HostState;

static int32_t host_gate_decision(void* ctx, const uint8_t* req, size_t len) {
    HostState* host = (HostState*)ctx;
    if (host->closed) return MEV_CLOSED;
    if (req == NULL && len != 0) return MEV_INVALID;
    if (len != MEV_GATE_DECISION_BODY_BYTES) return MEV_INVALID;
    host->gate_decisions++;
    host->last_len = len;
    return MEV_OK;
}

static int32_t host_inject(void* ctx, const uint8_t* req, size_t len) {
    HostState* host = (HostState*)ctx;
    if (host->closed) return MEV_CLOSED;
    if (req == NULL && len != 0) return MEV_INVALID;
    host->injects++;
    host->last_len = len;
    return len > 4096 ? MEV_DROPPED : MEV_OK;
}

static int32_t host_subscribe(void* ctx, const uint8_t* sub, size_t len) {
    HostState* host = (HostState*)ctx;
    if (host->closed) return MEV_CLOSED;
    if (sub == NULL && len != 0) return MEV_INVALID;
    host->subscribes++;
    host->last_len = len;
    return MEV_OK;
}

static int32_t host_query(void* ctx, uint16_t kind, const uint8_t* req,
                          size_t len) {
    HostState* host = (HostState*)ctx;
    if (host->closed) return MEV_CLOSED;
    if (req == NULL && len != 0) return MEV_INVALID;
    if (kind != MEV_QUERY_GET_ACCOUNTS && kind != MEV_QUERY_GET_BANKS)
        return MEV_INVALID;
    host->queries++;
    host->last_query_kind = kind;
    host->last_len = len;
    return MEV_OK;
}

static void host_log(void* ctx, uint32_t level, const uint8_t* msg,
                     size_t len) {
    HostState* host = (HostState*)ctx;
    if (host->closed) return;
    (void)msg;
    host->logs++;
    host->last_level = level;
    host->last_len = len;
}

/* CLOCK_MONOTONIC in nanoseconds; 0 if the clock cannot be read. */
static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* The real clock, whether or not the host is closed. */
static uint64_t host_now_ns(void* ctx) {
    (void)ctx;
    return monotonic_ns();
}

/* ---- a module -------------------------------------------------------- */

typedef struct Module {
    MevHost host; /* a copy: the table outlives the module */
    uint64_t records;
    uint64_t last_seq;
    uint32_t last_ring;
    uint16_t last_kind;
    uint16_t last_flags;
    size_t last_len;
} Module;

static Module the_module;
static int module_live;

uint32_t mev_abi_version(void) { return MEV_ABI_VERSION; }

static const char module_name[] = "c-smoke";
static const char module_version[] = "1.0.0";

/* The optional export, from string literals. */
MevModuleInfo mev_module_info(void) {
    MevModuleInfo info;
    info.name = (const uint8_t*)module_name;
    info.name_len = sizeof module_name - 1;
    info.version = (const uint8_t*)module_version;
    info.version_len = sizeof module_version - 1;
    return info;
}

/* The runner's table is of this module's major and at least its minor. A
 * variable, not the constant: with minor 0 the comparison would otherwise
 * be one a compiler warns about as always true. */
static int runner_compatible(uint32_t runner) {
    uint32_t mine = MEV_ABI_VERSION;
    return MEV_VERSION_MAJOR(runner) == MEV_VERSION_MAJOR(mine) &&
           MEV_VERSION_MINOR(runner) >= MEV_VERSION_MINOR(mine);
}

void* mev_create(const MevHost* host, const uint8_t* cfg, size_t cfg_len) {
    if (host == NULL || module_live) return NULL;
    if (cfg == NULL && cfg_len != 0) return NULL;
    /* The two leading words first, then only this header's part. */
    if (!runner_compatible(host->abi_version) || host->size < sizeof(MevHost))
        return NULL;
    memset(&the_module, 0, sizeof the_module);
    the_module.host = *host;
    module_live = 1;
    return &the_module;
}

void mev_on_record(void* m, uint16_t kind, uint16_t flags, uint64_t seq,
                   uint32_t ring_id, const uint8_t* payload, size_t len) {
    Module* module = (Module*)m;
    if (module == NULL || (payload == NULL && len != 0)) return;
    module->records++;
    module->last_kind = kind;
    module->last_flags = flags;
    module->last_seq = seq;
    module->last_ring = ring_id;
    module->last_len = len;
}

void mev_destroy(void* m) {
    if (m != NULL) module_live = 0;
}

/* ---- the run --------------------------------------------------------- */

static int failures;
static uint8_t big[8192];

#define CHECK(cond)                                                \
    do {                                                           \
        if (!(cond)) {                                             \
            fprintf(stderr, "%s:%d: failed: %s\n", __FILE__,      \
                    __LINE__, #cond);                              \
            failures++;                                            \
        }                                                          \
    } while (0)

int main(void) {
    HostState state;
    MevHost host;
    const uint8_t cfg[] = "key=value\n";
    uint8_t bytes[64];
    size_t i;

    memset(&state, 0, sizeof state);
    memset(&host, 0, sizeof host);
    memset(bytes, 0x5A, sizeof bytes);
    host.abi_version = MEV_ABI_VERSION;
    host.size = (uint32_t)sizeof host;
    host.feed_version = MEV_FEED_VERSION_1_0;
    host.shred_version = 0;
    host.ctx = &state;
    host.inject = host_inject;
    host.subscribe = host_subscribe;
    host.query = host_query;
    host.log = host_log;
    host.now_ns = host_now_ns;
    host.generation = 7;
    for (i = 0; i < sizeof host.identity; i++) host.identity[i] = (uint8_t)i;
    host.capabilities = MEV_HOST_CAP_INJECT | MEV_HOST_CAP_GATE;
    host.gate_decision = host_gate_decision;

    CHECK(mev_abi_version() == 0x00010002u);
    CHECK(MEV_VERSION_MAJOR(mev_abi_version()) == 1);
    CHECK(MEV_VERSION_MINOR(mev_abi_version()) == 2);
    CHECK(mev_create(NULL, cfg, sizeof cfg - 1) == NULL);
    CHECK(mev_create(&host, NULL, 3) == NULL);

    /* The optional export, read the way the runner reads it. */
    MevModuleInfo info = mev_module_info();
    CHECK(info.name_len == 7 && memcmp(info.name, "c-smoke", 7) == 0);
    CHECK(info.version_len == 5 && memcmp(info.version, "1.0.0", 5) == 0);

    /* Another major, an older ABI 1.0 runner or shorter table is refused by a
     * strict 1.1 C module checking host->size >= sizeof(MevHost), and a newer
     * minor than this module's is fine. Conversely, an ABI 1.0 module checking
     * major == 1 && host->size >= 104 accepts the 112-byte ABI 1.1 table. */
    {
        MevHost other = host;
        other.abi_version = MEV_VERSION(2, 0);
        CHECK(mev_create(&other, cfg, sizeof cfg - 1) == NULL);
        other.abi_version = MEV_VERSION(0, 1);
        CHECK(mev_create(&other, cfg, sizeof cfg - 1) == NULL);
        other.abi_version = MEV_VERSION(1, 0);
        other.size = 104;
        CHECK(mev_create(&other, cfg, sizeof cfg - 1) == NULL);
        other.abi_version = MEV_VERSION(1, 1);
        other.size = 112;
        CHECK(mev_create(&other, cfg, sizeof cfg - 1) == NULL);
        other.abi_version = MEV_ABI_VERSION;
        other.size = 88;
        CHECK(mev_create(&other, cfg, sizeof cfg - 1) == NULL);
        other.abi_version = MEV_VERSION(1, 3);
        other.size = (uint32_t)sizeof other;
        void* newer = mev_create(&other, cfg, sizeof cfg - 1);
        CHECK(newer != NULL);
        mev_destroy(newer);
        CHECK(MEV_VERSION_MAJOR(host.abi_version) == 1 && host.size >= 104u &&
              host.size >= 112u);
    }

    /* cfg = NULL with length 0 is an empty configuration. */
    void* m = mev_create(&host, NULL, 0);
    CHECK(m != NULL);
    mev_destroy(m);
    m = mev_create(&host, cfg, sizeof cfg - 1);
    CHECK(m != NULL);

    Module* module = (Module*)m;
    CHECK(module->host.generation == 7);
    CHECK(module->host.identity[31] == 31);
    CHECK(module->host.feed_version == MEV_FEED_VERSION_1_0);
    CHECK(module->host.abi_version == MEV_ABI_VERSION);
    CHECK(module->host.capabilities == (MEV_HOST_CAP_INJECT | MEV_HOST_CAP_GATE));
    CHECK(module->host.gate_decision == host_gate_decision);

    mev_on_record(m, 3, 0, 41, 0, bytes, sizeof bytes);
    mev_on_record(m, 9, 0, 42, 3, NULL, 0);
    CHECK(module->records == 2);
    CHECK(module->last_kind == 9 && module->last_seq == 42);
    CHECK(module->last_ring == 3 && module->last_len == 0);

    /* Every callback, through the copy the module keeps. */
    const MevHost* h = &module->host;
    CHECK(h->inject(h->ctx, bytes, sizeof bytes) == MEV_OK);
    CHECK(h->inject(h->ctx, NULL, 8) == MEV_INVALID);
    CHECK(h->inject(h->ctx, big, sizeof big) == MEV_DROPPED);
    CHECK(h->subscribe(h->ctx, bytes, 24) == MEV_OK);
    CHECK(h->query(h->ctx, MEV_QUERY_GET_ACCOUNTS, bytes, 40) == MEV_OK);
    CHECK(h->query(h->ctx, MEV_QUERY_GET_BANKS, bytes, 16) == MEV_OK);
    CHECK(h->query(h->ctx, 3, bytes, 16) == MEV_INVALID);
    {
        uint8_t gate_body[MEV_GATE_DECISION_BODY_BYTES];
        memset(gate_body, 0, sizeof gate_body);
        gate_body[80] = MEV_GATE_DECISION_DONE_NO_ARB;
        CHECK(h->gate_decision(h->ctx, gate_body, sizeof gate_body) == MEV_OK);
        CHECK(h->gate_decision(h->ctx, gate_body, 16) == MEV_INVALID);
        CHECK(h->gate_decision(h->ctx, NULL, sizeof gate_body) == MEV_INVALID);
    }
    h->log(h->ctx, 2, (const uint8_t*)"hello", 5);
    /* now_ns is the monotonic clock: bracketed by direct reads. */
    uint64_t before = monotonic_ns();
    uint64_t open_ns = h->now_ns(h->ctx);
    uint64_t after = monotonic_ns();
    CHECK(before != 0);
    CHECK(before <= open_ns && open_ns <= after);
    CHECK(state.injects == 2 && state.subscribes == 1 && state.queries == 2 &&
          state.gate_decisions == 1);
    CHECK(state.last_query_kind == MEV_QUERY_GET_BANKS);
    CHECK(state.logs == 1 && state.last_level == 2 && state.last_len == 5);

    /* Entering mev_destroy closes the host. */
    state.closed = 1;
    mev_destroy(m);
    CHECK(h->inject(h->ctx, bytes, 8) == MEV_CLOSED);
    CHECK(h->subscribe(h->ctx, bytes, 24) == MEV_CLOSED);
    CHECK(h->query(h->ctx, MEV_QUERY_GET_BANKS, bytes, 16) == MEV_CLOSED);
    CHECK(h->gate_decision(h->ctx, bytes, MEV_GATE_DECISION_BODY_BYTES) == MEV_CLOSED);
    h->log(h->ctx, 2, (const uint8_t*)"late", 4);
    CHECK(state.logs == 1);
    /* Closed: still the monotonic clock, and it has not gone back. */
    before = monotonic_ns();
    uint64_t closed_ns = h->now_ns(h->ctx);
    after = monotonic_ns();
    CHECK(before <= closed_ns && closed_ns <= after);
    CHECK(closed_ns >= open_ns);
    /* It advances: wait for the next reading that differs. */
    uint64_t later = closed_ns;
    for (i = 0; i < 100000000u && later == closed_ns; i++)
        later = h->now_ns(h->ctx);
    CHECK(later > closed_ns);

    if (failures != 0) {
        fprintf(stderr, "mev_module.h smoke: %d failure(s)\n", failures);
        return 1;
    }
    puts("mev_module.h smoke: ok");
    return 0;
}
