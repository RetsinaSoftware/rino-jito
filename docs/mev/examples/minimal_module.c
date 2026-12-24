/*
 * Minimal standalone C11 MEV module example.
 *
 * Built against mev-api/include/mev_module.h alone — no Rust toolchain or
 * validator crates required:
 *
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -shared -fPIC \
 *      -I mev-api/include docs/mev/examples/minimal_module.c \
 *      -o libmev_minimal_c_example.so
 *
 * Normative references:
 *   - docs/mev/module-abi.md
 *   - docs/mev/feed-format.md
 */

#include "mev_module.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Feed record kinds (docs/mev/feed-format.md section 3). */
#define KIND_TX_COMMIT 1u
#define KIND_ACCOUNT_WRITE 2u
#define KIND_BANK_STATUS 3u
#define KIND_LOSS 7u
#define KIND_BANK_EVENT 8u
#define KIND_SUBSCRIPTION_ACTIVE 9u
#define KIND_BANKS_REPLY 10u
#define KIND_CAUGHT_UP 12u

/* TX_COMMIT tx_flags bits (docs/mev/feed-format.md section 3.1.1). */
#define TX_HAS_EXT 0x10u
#define TX_BODY_OMITTED 0x20u

/* SubscribeHeader flags (docs/mev/feed-format.md section 4.1). */
#define SUB_FULL_WRITE_SET 0x01u

/* Exact v1.0 wire sizes. */
#define TX_COMMIT_FIXED_BYTES 144u
#define ACCOUNT_WRITE_FIXED_BYTES 88u
#define EXT_SECTION_HEADER_BYTES 8u
#define ACCOUNT_WRITE_RECORD_MIN_BYTES (32u + ACCOUNT_WRITE_FIXED_BYTES)
#define BANK_STATUS_BYTES 128u
#define LOSS_BYTES 48u
#define BANK_EVENT_BYTES 56u
#define SUBSCRIPTION_ACTIVE_BYTES 40u
#define BANKS_REPLY_FIXED_BYTES 64u
#define BANK_ENTRY_BYTES 40u
#define CAUGHT_UP_BYTES 32u
#define SUBSCRIBE_HEADER_BYTES 24u

/* Little-endian readers (never cast structs over wire bytes). */
static uint16_t read_u16_le(const uint8_t* p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t read_u32_le(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_u64_le(const uint8_t* p) {
    return (uint64_t)read_u32_le(p) | ((uint64_t)read_u32_le(p + 4) << 32);
}

static void write_u32_le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void write_u64_le(uint8_t* p, uint64_t v) {
    write_u32_le(p, (uint32_t)(v & 0xFFFFFFFFu));
    write_u32_le(p + 4, (uint32_t)(v >> 32));
}

static size_t align8(size_t n) { return (n + 7u) & ~(size_t)7u; }

/*
 * Check whether bytes after the known body exceed the 0..15 zero bytes of
 * 16-byte ring padding. Under feed major 1, trailing bytes are never an error:
 * a newer feed minor may append fields after an existing record body.
 */
static int has_extra_trailing(const uint8_t* payload, size_t len,
                              size_t body_len) {
    size_t rest_len;
    size_t allowance;
    size_t i;

    if (len <= body_len) return 0;
    rest_len = len - body_len;
    allowance = (16u - (body_len % 16u)) % 16u;
    if (rest_len > allowance) return 1;
    for (i = 0; i < rest_len; i++) {
        if (payload[body_len + i] != 0u) return 1;
    }
    return 0;
}

typedef struct MinimalModule {
    MevHost host;
    uint64_t sub_version;
    uint32_t sub_flags;
    uint64_t records;
    uint64_t tx_commits;
    uint64_t account_writes;
    uint64_t bank_statuses;
    uint64_t bank_events;
    uint64_t losses;
    uint64_t banks_replies;
    uint64_t caught_ups;
    uint64_t sub_activations;
    uint64_t last_active_sub;
    uint64_t unknown_kinds;
    uint64_t ignored_trailing;
    uint64_t parse_errors;
    uint64_t last_logged_records;
} MinimalModule;

static void host_log_str(const MevHost* host, uint32_t level, const char* msg) {
    host->log(host->ctx, level, (const uint8_t*)msg, strlen(msg));
}

static int parse_u64_decimal(const uint8_t* s, size_t len, uint64_t* out) {
    uint64_t val = 0;
    size_t i;

    if (len == 0) return 0;
    for (i = 0; i < len; i++) {
        uint8_t c = s[i];
        uint64_t digit;
        if (c < (uint8_t)'0' || c > (uint8_t)'9') return 0;
        digit = (uint64_t)(c - (uint8_t)'0');
        if (val > (UINT64_MAX - digit) / 10u) return 0;
        val = val * 10u + digit;
    }
    *out = val;
    return 1;
}

/*
 * Parse optional "key=value\n" configuration passed by --set k=v.
 * Supported keys:
 *   sub_version=<u64>       (default 1)
 *   full_write_set=0|1      (default 0)
 */
static int parse_config(MinimalModule* m, const uint8_t* cfg, size_t cfg_len) {
    size_t pos = 0;

    while (pos < cfg_len) {
        size_t line_start = pos;
        size_t line_end;
        size_t eq;
        size_t key_len;
        const uint8_t* key;
        const uint8_t* val;
        size_t val_len;

        while (pos < cfg_len && cfg[pos] != (uint8_t)'\n') pos++;
        line_end = pos;
        if (pos < cfg_len && cfg[pos] == (uint8_t)'\n') pos++;
        if (line_end == line_start) continue;

        eq = line_start;
        while (eq < line_end && cfg[eq] != (uint8_t)'=') eq++;
        if (eq == line_start || eq == line_end) return 0;

        key = cfg + line_start;
        key_len = eq - line_start;
        val = cfg + eq + 1u;
        val_len = line_end - (eq + 1u);

        if (key_len == 11u && memcmp(key, "sub_version", 11u) == 0) {
            if (!parse_u64_decimal(val, val_len, &m->sub_version)) return 0;
        } else if (key_len == 14u && memcmp(key, "full_write_set", 14u) == 0) {
            uint64_t flag = 0;
            if (!parse_u64_decimal(val, val_len, &flag) || flag > 1u) return 0;
            if (flag == 1u) m->sub_flags |= SUB_FULL_WRITE_SET;
        } else {
            return 0;
        }
    }
    return 1;
}

static int runner_abi_compatible(uint32_t runner_abi) {
    uint32_t mine = MEV_ABI_VERSION;
    return MEV_VERSION_MAJOR(runner_abi) == MEV_VERSION_MAJOR(mine) &&
           MEV_VERSION_MINOR(runner_abi) >= MEV_VERSION_MINOR(mine);
}

/* Parse TX_COMMIT structure enough to validate its body and find its end. */
static int parse_tx_commit_len(const uint8_t* payload, size_t len,
                               size_t* out_body_len) {
    uint8_t tx_flags;
    uint16_t num_writes;
    uint32_t body_len;
    uint32_t ext_len;
    size_t pos;
    uint16_t i;

    if (len < TX_COMMIT_FIXED_BYTES) return 0;
    tx_flags = payload[129];
    num_writes = read_u16_le(payload + 130);
    body_len = read_u32_le(payload + 132);
    ext_len = read_u32_le(payload + 140);

    if (((tx_flags & TX_HAS_EXT) != 0u) != (ext_len != 0u)) return 0;
    if ((tx_flags & TX_BODY_OMITTED) != 0u && body_len != 0u) return 0;

    pos = TX_COMMIT_FIXED_BYTES;
    if ((tx_flags & TX_BODY_OMITTED) == 0u) {
        if ((size_t)body_len > len - pos) return 0;
        pos += (size_t)body_len;
        pos = align8(pos);
        if (pos > len) return 0;
    }

    for (i = 0; i < num_writes; i++) {
        uint32_t copied_len;
        size_t entry_len;
        if (len - pos < ACCOUNT_WRITE_FIXED_BYTES) return 0;
        copied_len = read_u32_le(payload + pos + 76u);
        if ((size_t)copied_len > len - pos - ACCOUNT_WRITE_FIXED_BYTES)
            return 0;
        entry_len = align8(ACCOUNT_WRITE_FIXED_BYTES + (size_t)copied_len);
        if (entry_len > len - pos) return 0;
        pos += entry_len;
    }

    if (ext_len != 0u) {
        size_t ext_end;
        if ((size_t)ext_len > len - pos) return 0;
        ext_end = pos + (size_t)ext_len;
        /* Walk and skip all extension sections (unknown kinds are ignored). */
        while (pos < ext_end) {
            uint32_t sec_len;
            size_t sec_total;
            if (ext_end - pos < EXT_SECTION_HEADER_BYTES) return 0;
            sec_len = read_u32_le(payload + pos + 4u);
            if ((size_t)sec_len > ext_end - pos - EXT_SECTION_HEADER_BYTES)
                return 0;
            sec_total = align8(EXT_SECTION_HEADER_BYTES + (size_t)sec_len);
            if (sec_total > ext_end - pos) return 0;
            pos += sec_total;
        }
    }

    *out_body_len = pos;
    return 1;
}

/* ---- Required & optional ABI exports --------------------------------- */

uint32_t mev_abi_version(void) { return MEV_ABI_VERSION; }

static const char MODULE_NAME[] = "c-minimal-example";
static const char MODULE_VERSION[] = "1.0.0";

MevModuleInfo mev_module_info(void) {
    MevModuleInfo info;
    info.name = (const uint8_t*)MODULE_NAME;
    info.name_len = sizeof(MODULE_NAME) - 1u;
    info.version = (const uint8_t*)MODULE_VERSION;
    info.version_len = sizeof(MODULE_VERSION) - 1u;
    return info;
}

void* mev_create(const MevHost* host, const uint8_t* cfg, size_t cfg_len) {
    MinimalModule* m;
    uint8_t sub_body[SUBSCRIBE_HEADER_BYTES];
    int32_t rc;
    char msg[256];

    if (host == NULL) return NULL;
    if (cfg == NULL && cfg_len != 0u) return NULL;
    if (!runner_abi_compatible(host->abi_version) ||
        host->size < sizeof(MevHost)) {
        return NULL;
    }
    if (host->inject == NULL || host->subscribe == NULL ||
        host->query == NULL || host->log == NULL || host->now_ns == NULL) {
        return NULL;
    }

    m = (MinimalModule*)calloc(1u, sizeof(*m));
    if (m == NULL) return NULL;

    m->host = *host;
    m->sub_version = 1u;

    if (!parse_config(m, cfg, cfg_len)) {
        free(m);
        return NULL;
    }

    /* Submit initial subscription: 24-byte SubscribeHeader, 0 owners/accounts. */
    memset(sub_body, 0, sizeof(sub_body));
    write_u64_le(sub_body + 0u, m->sub_version);
    write_u32_le(sub_body + 8u, m->sub_flags);
    write_u32_le(sub_body + 12u, UINT32_MAX);
    write_u32_le(sub_body + 16u, 0u);
    write_u32_le(sub_body + 20u, 0u);

    rc = m->host.subscribe(m->host.ctx, sub_body, sizeof(sub_body));
    if (rc != MEV_OK) {
        free(m);
        return NULL;
    }

    (void)snprintf(
        msg, sizeof(msg),
        "c-minimal-example: started gen=%" PRIu64 " feed=%u.%u shred=%" PRIu32
        " sub_version=%" PRIu64,
        m->host.generation, MEV_VERSION_MAJOR(m->host.feed_version),
        MEV_VERSION_MINOR(m->host.feed_version), m->host.shred_version,
        m->sub_version);
    host_log_str(&m->host, 0u, msg);

    return m;
}

void mev_on_record(void* ptr, uint16_t kind, uint16_t flags, uint64_t seq,
                   uint32_t ring_id, const uint8_t* payload, size_t len) {
    MinimalModule* m = (MinimalModule*)ptr;
    size_t body_len = 0;

    /* Unknown top-level flags bits are ignored; seq and ring_id unused here. */
    (void)flags;
    (void)seq;
    (void)ring_id;

    if (m == NULL || (payload == NULL && len != 0u)) return;
    m->records++;

    switch (kind) {
        case KIND_TX_COMMIT:
            if (!parse_tx_commit_len(payload, len, &body_len)) {
                m->parse_errors++;
                return;
            }
            m->tx_commits++;
            break;

        case KIND_ACCOUNT_WRITE: {
            uint32_t copied_len;
            if (len < ACCOUNT_WRITE_RECORD_MIN_BYTES) {
                m->parse_errors++;
                return;
            }
            copied_len = read_u32_le(payload + 32u + 76u);
            if ((size_t)copied_len > len - ACCOUNT_WRITE_RECORD_MIN_BYTES) {
                m->parse_errors++;
                return;
            }
            body_len = align8(ACCOUNT_WRITE_RECORD_MIN_BYTES +
                              (size_t)copied_len);
            if (body_len > len) {
                m->parse_errors++;
                return;
            }
            m->account_writes++;
            break;
        }

        case KIND_BANK_STATUS:
            if (len < BANK_STATUS_BYTES) {
                m->parse_errors++;
                return;
            }
            body_len = BANK_STATUS_BYTES;
            m->bank_statuses++;
            break;

        case KIND_LOSS:
            if (len < LOSS_BYTES) {
                m->parse_errors++;
                return;
            }
            body_len = LOSS_BYTES;
            m->losses++;
            break;

        case KIND_BANK_EVENT:
            if (len < BANK_EVENT_BYTES) {
                m->parse_errors++;
                return;
            }
            body_len = BANK_EVENT_BYTES;
            m->bank_events++;
            break;

        case KIND_SUBSCRIPTION_ACTIVE: {
            char msg[160];
            uint64_t sub_ver;
            uint64_t watermark;
            if (len < SUBSCRIPTION_ACTIVE_BYTES) {
                m->parse_errors++;
                return;
            }
            watermark = read_u64_le(payload + 24u);
            sub_ver = read_u64_le(payload + 32u);
            body_len = SUBSCRIPTION_ACTIVE_BYTES;
            m->sub_activations++;
            m->last_active_sub = sub_ver;
            (void)snprintf(
                msg, sizeof(msg),
                "c-minimal-example: subscription_active sub_version=%" PRIu64
                " watermark=%" PRIu64,
                sub_ver, watermark);
            host_log_str(&m->host, 0u, msg);
            break;
        }

        case KIND_BANKS_REPLY: {
            uint16_t num;
            if (len < BANKS_REPLY_FIXED_BYTES) {
                m->parse_errors++;
                return;
            }
            num = read_u16_le(payload + 56u);
            body_len = BANKS_REPLY_FIXED_BYTES + (size_t)num * BANK_ENTRY_BYTES;
            if (body_len > len) {
                m->parse_errors++;
                return;
            }
            m->banks_replies++;
            break;
        }

        case KIND_CAUGHT_UP: {
            if (len < CAUGHT_UP_BYTES) {
                m->parse_errors++;
                return;
            }
            body_len = CAUGHT_UP_BYTES;
            m->caught_ups++;
            if (m->records != m->last_logged_records) {
                char msg[256];
                m->last_logged_records = m->records;
                (void)snprintf(
                    msg, sizeof(msg),
                    "c-minimal-example: stats records=%" PRIu64
                    " tx=%" PRIu64 " status=%" PRIu64 " events=%" PRIu64
                    " unknown=%" PRIu64 " trailing=%" PRIu64
                    " parse_errors=%" PRIu64,
                    m->records, m->tx_commits, m->bank_statuses,
                    m->bank_events, m->unknown_kinds, m->ignored_trailing,
                    m->parse_errors);
                host_log_str(&m->host, 0u, msg);
            }
            break;
        }

        default:
            /* Forward compatibility: ignore unknown record kinds without error. */
            m->unknown_kinds++;
            return;
    }

    if (has_extra_trailing(payload, len, body_len)) {
        m->ignored_trailing++;
    }
}

void mev_destroy(void* ptr) {
    MinimalModule* m = (MinimalModule*)ptr;
    if (m == NULL) return;

    /*
     * Note: MevHost is closed before mev_destroy is entered, so host->log is
     * a no-op here. Write the final summary to stderr directly.
     */
    (void)fprintf(
        stderr,
        "c-minimal-example: destroy records=%" PRIu64 " tx=%" PRIu64
        " status=%" PRIu64 " events=%" PRIu64 " sub_active=%" PRIu64
        " unknown=%" PRIu64 " trailing=%" PRIu64 " parse_errors=%" PRIu64 "\n",
        m->records, m->tx_commits, m->bank_statuses, m->bank_events,
        m->sub_activations, m->unknown_kinds, m->ignored_trailing,
        m->parse_errors);
    (void)fflush(stderr);
    free(m);
}
