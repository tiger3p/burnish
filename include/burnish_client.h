/*
 * Burnish Native Client C ABI (`libburnish_client`)
 *
 * Thin, stable C99/C11 ABI over the Zig native SDK (`burnish_client`).
 * Preserves the native TLS framing, route cache, bounded receive-credit
 * backpressure, `auto_reobserve`, RequestKey idempotency, and `outcome_unknown`
 * without duplicating protocol code in host languages.
 *
 * API Scope Boundary:
 *  - Covers application data-plane operations (mutations, search, paging,
 *    Point-GET, routes, lookup, ingest sessions) and data-lifecycle operations
 *    (`delete_by_query`, `update_by_query`, `get_by_query`, `cancel_by_query`).
 *  - Cluster topology and security administration (`schema`, `layout`,
 *    `membership`, `owner`, `backup`, `verify_backup`, `restore`, `rotate_key`)
 *    remains operator-only via `burnish admin` CLI and HTTP admin endpoints;
 *    `burnish_result_kind()` and `burnish_result_to_json()` still recognize all 36 result
 *    kinds for uniform diagnostics.
 *
 * Ownership & Lease Contract:
 *  - Every `burnish_request_t*` and `burnish_result_t*` holds an accounted lease inside
 *    its parent `burnish_client_t*` memory budget.
 *  - `burnish_client_submit()` and `burnish_client_call_sync()` consume `*req_inout` on
 *    success and set `*req_inout = NULL`. On submission error, `*req_inout` is
 *    untouched and the caller retains ownership (`burnish_request_release`).
 *  - Every non-NULL `burnish_result_t*` delivered via `burnish_completion_t` MUST be
 *    released with `burnish_result_release()`.
 *  - Every JSON string allocated by `burnish_result_to_json()` MUST be freed with
 *    `burnish_string_free()`.
 *  - Shutdown order: `burnish_client_close()` -> `burnish_client_join()` -> release all
 *    outstanding `burnish_request_t*` / `burnish_result_t*` -> `burnish_client_destroy()`.
 *    If leases remain held or `burnish_client_join()` has not completed,
 *    `burnish_client_destroy()` returns `BURNISH_ERR_LEAKED_LEASES` without freeing the
 *    client handle so the caller can finish joining / release leases and retry.
 */
#ifndef BURNISH_CLIENT_H
#define BURNISH_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BURNISH_CLIENT_ABI_VERSION 1u

typedef struct burnish_client burnish_client_t;
typedef struct burnish_request burnish_request_t;
typedef struct burnish_result burnish_result_t;

typedef enum burnish_status {
    BURNISH_OK = 0,
    BURNISH_ERR_INVALID_ARG = 1,
    BURNISH_ERR_OUT_OF_MEMORY = 2,
    BURNISH_ERR_NOT_READY = 3,
    BURNISH_ERR_CLOSING = 4,
    BURNISH_ERR_ACTIVE_CALL_LIMIT = 5,
    BURNISH_ERR_INPUT_TOO_LARGE = 6,
    BURNISH_ERR_INVALID_JSON = 7,
    BURNISH_ERR_INVALID_DSL = 8,
    BURNISH_ERR_OUTCOME_UNKNOWN = 9,
    BURNISH_ERR_DEADLINE_EXCEEDED = 10,
    BURNISH_ERR_TRANSPORT = 11,
    BURNISH_ERR_SELF_JOIN = 12,
    BURNISH_ERR_LEAKED_LEASES = 13,
    BURNISH_ERR_INTERNAL = 14,
    BURNISH_STATUS_FORCE_INT32 = 0x7fffffff
} burnish_status_t;

typedef enum burnish_operation {
    BURNISH_OP_PUT = 1,
    BURNISH_OP_PATCH = 2,
    BURNISH_OP_DELETE = 3,
    BURNISH_OP_FORCE_INT32 = 0x7fffffff
} burnish_operation_t;

typedef enum burnish_existence {
    BURNISH_EXISTENCE_ANY = 0,
    BURNISH_EXISTENCE_MISSING = 1,
    BURNISH_EXISTENCE_PRESENT = 2,
    BURNISH_EXISTENCE_FORCE_INT32 = 0x7fffffff
} burnish_existence_t;

typedef enum burnish_completion_kind {
    BURNISH_COMPLETION_RESULT = 1,
    BURNISH_COMPLETION_TRANSPORT_ERROR = 2,
    BURNISH_COMPLETION_KIND_FORCE_INT32 = 0x7fffffff
} burnish_completion_kind_t;

typedef enum burnish_result_kind {
    BURNISH_RESULT_UNKNOWN = 0,
    BURNISH_RESULT_MUTATION = 1,
    BURNISH_RESULT_LOOKUP = 2,
    BURNISH_RESULT_SEARCH = 3,
    BURNISH_RESULT_PAGE_CLOSED = 4,
    BURNISH_RESULT_ROUTES = 5,
    BURNISH_RESULT_INGEST = 6,
    BURNISH_RESULT_FAILURE = 7,
    BURNISH_RESULT_ENTITY = 8,
    BURNISH_RESULT_SCHEMA = 9,
    BURNISH_RESULT_LAYOUT = 10,
    BURNISH_RESULT_MEMBERSHIP = 11,
    BURNISH_RESULT_OWNER = 12,
    BURNISH_RESULT_BACKUP = 13,
    BURNISH_RESULT_VERIFY_BACKUP = 14,
    BURNISH_RESULT_RESTORE = 15,
    BURNISH_RESULT_BY_QUERY = 16,
    BURNISH_RESULT_ROTATE_KEY = 17,
    BURNISH_RESULT_COLLECTION = 18,
    BURNISH_RESULT_COLLECTIONS = 19,
    BURNISH_RESULT_COLLECTION_GET = 20,
    BURNISH_RESULT_COLLECTION_UPDATE = 21,
    BURNISH_RESULT_COLLECTION_DROP = 22,
    BURNISH_RESULT_ANALYZE = 23,
    BURNISH_RESULT_IAM_AUTH = 24,
    BURNISH_RESULT_IAM_PRINCIPAL = 25,
    BURNISH_RESULT_IAM_ROLES = 26,
    BURNISH_RESULT_IAM_ROLE = 27,
    BURNISH_RESULT_IAM_USERS = 28,
    BURNISH_RESULT_IAM_USER = 29,
    BURNISH_RESULT_IAM_API_KEYS = 30,
    BURNISH_RESULT_IAM_API_KEY_CREATED = 31,
    BURNISH_RESULT_IAM_DELETED = 32,
    BURNISH_RESULT_ADMIN_CLUSTER = 33,
    BURNISH_RESULT_ADMIN_JOBS = 34,
    BURNISH_RESULT_ADMIN_BACKUPS = 35,
    BURNISH_RESULT_ADMIN_LOGS = 36,
    BURNISH_RESULT_KIND_FORCE_INT32 = 0x7fffffff
} burnish_result_kind_t;

typedef struct burnish_endpoint {
    const char* host;
    uint16_t port;
    /* Optional TLS SNI server name (NULL falls back to ClientOptions.server_name or host). */
    const char* server_name;
} burnish_endpoint_t;

typedef struct burnish_client_options {
    uint32_t struct_size;
    const char* host;
    uint16_t port;
    const char* server_name;
    /* PEM trust bundle path, or NULL to use the host system CA trust store. */
    const char* trust_pem_file;
    const char* credential;
    size_t credential_len;
    /* Optional 32-hex domain pin (NULL for dynamic negotiation). */
    const char* expected_domain_hex;
    /* Optional NUL-terminated principal pin (NULL to skip). */
    const char* expected_client;
    size_t heap_bytes;
    size_t active_calls;
    size_t connections; /* 0 = SDK default */
    size_t frame_bytes;
    size_t worker_count;
    uint64_t handshake_ns;
    uint64_t drain_ns;
    size_t certificate_bytes;
    size_t default_input_limit;    /* 0 = frame_bytes */
    size_t default_response_bytes; /* 0 = frame_bytes */
    uint64_t default_deadline_ns;  /* 0 = 30s */
    /* Optional multi-seed bootstrap list (`ZS-288`). When non-empty, supersedes `host`/`port`. */
    const burnish_endpoint_t* endpoints;
    size_t endpoint_count;
} burnish_client_options_t;

typedef struct burnish_call_options {
    uint32_t struct_size;
    size_t response_bytes; /* 0 = client default */
    uint64_t deadline_ns;  /* 0 = client default */
    bool auto_reobserve;
} burnish_call_options_t;

typedef struct burnish_mutation_cond {
    burnish_existence_t existence;
    /* Optional 64-hex (32-byte) constraints (NULL if unused). */
    const char* revision_hex;
    const char* incarnation_hex;
    const char* schema_constraint_hex;
} burnish_mutation_cond_t;

typedef struct burnish_ticket {
    uint8_t generation[16];
    uint64_t ordinal;
} burnish_ticket_t;

typedef struct burnish_completion {
    burnish_completion_kind_t kind;
    /* Owned by caller when kind == BURNISH_COMPLETION_RESULT; release via burnish_result_release(). */
    burnish_result_t* result;
    /* Populated when kind == BURNISH_COMPLETION_TRANSPORT_ERROR. */
    burnish_status_t transport_status;
    /* True whenever a mutating/ingest call may have committed despite error. */
    bool outcome_unknown;
} burnish_completion_t;

typedef void (*burnish_completed_fn)(void* context, burnish_completion_t completion);
typedef void (*burnish_closed_fn)(void* context, burnish_ticket_t ticket);

/*
 * Async observer callbacks execute on SDK worker threads.
 * Callbacks MUST NOT call `burnish_client_join()` or `burnish_client_call_sync()`.
 * `closed` is guaranteed to fire exactly once after `completed` (or on cancel/close)
 * and marks the point where `context` may safely be freed by the caller.
 */
typedef struct burnish_observer {
    void* context;
    burnish_completed_fn completed;
    burnish_closed_fn closed;
} burnish_observer_t;

typedef struct burnish_statistics {
    uint64_t prepaid_calls;
    uint64_t explicit_calls;
    uint64_t ready_wait_ns;
    uint64_t permit_wait_ns;
    uint64_t sent_frames;
    uint64_t received_frames;
    uint64_t sent_plaintext_bytes;
    uint64_t received_plaintext_bytes;
    size_t heap_used_bytes;
    size_t heap_limit_bytes;
} burnish_statistics_t;

/* Version & diagnostics */
uint32_t burnish_client_abi_version(void);
const char* burnish_status_message(burnish_status_t status);

/* Client lifecycle */
void burnish_client_options_init(burnish_client_options_t* out_options);
burnish_status_t burnish_client_create(const burnish_client_options_t* options, burnish_client_t** out_client);
burnish_status_t burnish_client_await_ready(burnish_client_t* client);
burnish_status_t burnish_client_domain_hex(const burnish_client_t* client, char out_hex[33]);
size_t burnish_client_call_capacity(const burnish_client_t* client);
burnish_status_t burnish_client_statistics(const burnish_client_t* client, burnish_statistics_t* out_stats);
void burnish_client_close(burnish_client_t* client);
burnish_status_t burnish_client_join(burnish_client_t* client);
burnish_status_t burnish_client_destroy(burnish_client_t* client);

/* Request construction & lifetime */
burnish_status_t burnish_request_mutation_json(
    burnish_client_t* client,
    burnish_operation_t op,
    const char* kind,
    size_t kind_len,
    const char* key,
    size_t key_len,
    const char* request_key,
    size_t request_key_len,
    const burnish_mutation_cond_t* cond,
    const char* body_json,
    size_t body_json_len,
    burnish_request_t** out_req
);

burnish_status_t burnish_request_search_json(
    burnish_client_t* client,
    const char* dsl_json,
    size_t dsl_json_len,
    burnish_request_t** out_req
);

/* Build a snapshot-isolated Point-GET request. `options_json` may be NULL/0 for default (`nrt`, full `_source`). */
burnish_status_t burnish_request_get_entity(
    burnish_client_t* client,
    const char* kind,
    size_t kind_len,
    const char* key,
    size_t key_len,
    const char* options_json,
    size_t options_json_len,
    burnish_request_t** out_req
);

burnish_status_t burnish_request_next_page(
    burnish_client_t* client,
    const char* cursor_hex,
    size_t cursor_hex_len,
    uint64_t sequence,
    uint64_t size,
    burnish_request_t** out_req
);

burnish_status_t burnish_request_close_page(
    burnish_client_t* client,
    const char* cursor_hex,
    size_t cursor_hex_len,
    burnish_request_t** out_req
);

burnish_status_t burnish_request_routes(
    burnish_client_t* client,
    burnish_request_t** out_req
);

/* Build a `lookup_request` from a previously retained mutation request. */
burnish_status_t burnish_request_lookup(
    burnish_client_t* client,
    const burnish_request_t* original_mutation_req,
    burnish_request_t** out_req
);

/* Ingest session requests */
burnish_status_t burnish_request_ingest_begin(
    burnish_client_t* client,
    const char* id_hex,
    size_t id_hex_len,
    const char* const* kinds,
    size_t kinds_count,
    burnish_request_t** out_req
);

burnish_status_t burnish_request_ingest_append_json(
    burnish_client_t* client,
    const char* id_hex,
    size_t id_hex_len,
    uint64_t epoch,
    uint64_t page,
    uint64_t first,
    const char* items_json,
    size_t items_json_len,
    burnish_request_t** out_req
);

burnish_status_t burnish_request_ingest_seal(
    burnish_client_t* client,
    const char* id_hex,
    size_t id_hex_len,
    uint64_t epoch,
    uint64_t pages,
    uint64_t items,
    const char* digest_hex,
    size_t digest_hex_len,
    burnish_request_t** out_req
);

burnish_status_t burnish_request_ingest_get(
    burnish_client_t* client,
    const char* id_hex,
    size_t id_hex_len,
    uint64_t from,
    bool has_wait_for_terminal,
    uint64_t wait_for_terminal,
    burnish_request_t** out_req
);

burnish_status_t burnish_request_ingest_cancel(
    burnish_client_t* client,
    const char* id_hex,
    size_t id_hex_len,
    uint64_t epoch,
    burnish_request_t** out_req
);

/* Data-lifecycle by-query requests (`delete_by_query`, `update_by_query`, get, cancel) */
/* `id_hex` may be NULL/0 to use `"id"` from `body_json` or auto-generate a 32-hex task ID. */
burnish_status_t burnish_request_delete_by_query_json(
    burnish_client_t* client,
    const char* id_hex,
    size_t id_hex_len,
    const char* body_json,
    size_t body_json_len,
    burnish_request_t** out_req
);

burnish_status_t burnish_request_update_by_query_json(
    burnish_client_t* client,
    const char* id_hex,
    size_t id_hex_len,
    const char* body_json,
    size_t body_json_len,
    burnish_request_t** out_req
);

burnish_status_t burnish_request_by_query_get(
    burnish_client_t* client,
    const char* id_hex,
    size_t id_hex_len,
    bool wait_terminal,
    burnish_request_t** out_req
);

burnish_status_t burnish_request_by_query_cancel(
    burnish_client_t* client,
    const char* id_hex,
    size_t id_hex_len,
    burnish_request_t** out_req
);

/* Retain an additional independent handle to a request (e.g., for lookup reobservation). */
burnish_status_t burnish_request_retain(const burnish_request_t* req, burnish_request_t** out_req);
/* Inspect the RequestKey / ingest ID associated with a request BEFORE submission. */
const char* burnish_request_key(const burnish_request_t* req, size_t* out_len);
void burnish_request_release(burnish_request_t* req);

/* Submission, cancellation, and synchronous call */
void burnish_call_options_init(burnish_call_options_t* out_options);

burnish_status_t burnish_client_submit(
    burnish_client_t* client,
    burnish_request_t** req_inout,
    const burnish_call_options_t* options,
    burnish_observer_t observer,
    burnish_ticket_t* out_ticket
);

void burnish_client_cancel(burnish_client_t* client, burnish_ticket_t ticket);

burnish_status_t burnish_client_call_sync(
    burnish_client_t* client,
    burnish_request_t** req_inout,
    const burnish_call_options_t* options,
    burnish_completion_t* out_completion
);

/* Result inspection & release */
burnish_result_kind_t burnish_result_kind(const burnish_result_t* result);
bool burnish_result_outcome_unknown(const burnish_result_t* result);
/*
 * Serialize `result` to a NUL-terminated UTF-8 JSON buffer allocated by the library
 * (free with `burnish_string_free`). Pass `request_key == NULL, request_key_len == 0`
 * to fall back to the result descriptor's recorded RequestKey identity.
 */
burnish_status_t burnish_result_to_json(
    const burnish_result_t* result,
    const char* request_key,
    size_t request_key_len,
    const char* domain_hex,
    size_t domain_hex_len,
    char** out_json,
    size_t* out_len
);
void burnish_result_release(burnish_result_t* result);
void burnish_string_free(char* ptr);

#ifdef __cplusplus
}
#endif

#endif /* BURNISH_CLIENT_H */
