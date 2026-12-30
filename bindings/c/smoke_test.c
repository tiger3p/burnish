/*
 * Live C11 E2E & Lease-Leak Verification Harness for `libburnish_client` (ZS-268).
 * Compiled with `-std=c11 -Wall -Wextra -Werror` against `zig-out/include/burnish_client.h`
 * and linked against `zig-out/lib/libburnish_client.{dylib,so}`.
 */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "burnish_client.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));      \
            return 1;                                                              \
        }                                                                          \
    } while (0)

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool got_completed;
    bool got_closed;
    burnish_result_kind_t result_kind;
    burnish_ticket_t closed_ticket;
} async_state_t;

static void on_completed(void* ctx, burnish_completion_t comp) {
    async_state_t* st = (async_state_t*)ctx;
    pthread_mutex_lock(&st->mu);
    st->got_completed = true;
    if (comp.kind == BURNISH_COMPLETION_RESULT && comp.result != NULL) {
        st->result_kind = burnish_result_kind(comp.result);
        burnish_result_release(comp.result);
    }
    pthread_mutex_unlock(&st->mu);
}

static void on_closed(void* ctx, burnish_ticket_t ticket) {
    async_state_t* st = (async_state_t*)ctx;
    pthread_mutex_lock(&st->mu);
    st->got_closed = true;
    st->closed_ticket = ticket;
    pthread_cond_signal(&st->cv);
    pthread_mutex_unlock(&st->mu);
}

static bool extract_json_hex_field(const char* json, const char* needle, char* out, size_t expected_len) {
    const char* p = strstr(json, needle);
    if (!p) return false;
    p += strlen(needle);
    if (strlen(p) < expected_len) return false;
    memcpy(out, p, expected_len);
    out[expected_len] = '\0';
    return true;
}

static int run_drop_peer_check(const char* host, uint16_t port, const char* trust_pem, const char* credential) {
    burnish_client_options_t opts;
    burnish_client_options_init(&opts);
    opts.host = host;
    opts.port = port;
    opts.server_name = "localhost";
    opts.trust_pem_file = trust_pem;
    opts.credential = credential;
    opts.credential_len = strlen(credential);
    opts.worker_count = 1;
    opts.active_calls = 4;
    opts.connections = 1;
    opts.default_deadline_ns = 5000000000ULL;

    burnish_client_t* client = NULL;
    CHECK(burnish_client_create(&opts, &client) == BURNISH_OK && client != NULL, "drop_peer: create failed");
    CHECK(burnish_client_await_ready(client) == BURNISH_OK, "drop_peer: await_ready failed");

    const char* body = "{\"fields\":{\"title\":\"drop test\"}}";
    /* 1. Mid-flight TCP drop after input finishes -> transport error with outcome_unknown == true. */
    burnish_request_t* req = NULL;
    CHECK(burnish_request_mutation_json(
              client, BURNISH_OP_PUT, "art", 3, "c-ou-1", 6,
              "c-ou-key-1", 10, NULL, body, strlen(body), &req) == BURNISH_OK,
          "drop_peer: build PUT failed");
    burnish_completion_t comp;
    CHECK(burnish_client_call_sync(client, &req, NULL, &comp) == BURNISH_OK, "drop_peer: call_sync failed");
    CHECK(req == NULL, "drop_peer: request not consumed");
    CHECK(comp.kind == BURNISH_COMPLETION_TRANSPORT_ERROR, "drop_peer: expected transport error");
    CHECK(comp.result == NULL, "drop_peer: result must be NULL on transport error");
    CHECK(comp.outcome_unknown == true, "drop_peer: outcome_unknown MUST be true");

    /* 2. Server-side `observation_failed` Failure -> BURNISH_RESULT_FAILURE with outcome_unknown == true
     *    and burnish_result_to_json(NULL, 0) falling back to descriptor request_key. */
    burnish_request_t* req2 = NULL;
    CHECK(burnish_request_mutation_json(
              client, BURNISH_OP_PUT, "art", 3, "ou-server-fail", 14,
              "c-ou-fail-key", 13, NULL, body, strlen(body), &req2) == BURNISH_OK,
          "drop_peer: build server-fail PUT failed");
    CHECK(burnish_client_call_sync(client, &req2, NULL, &comp) == BURNISH_OK, "drop_peer: server-fail call_sync failed");
    CHECK(comp.kind == BURNISH_COMPLETION_RESULT && comp.result != NULL, "drop_peer: expected failure result");
    CHECK(burnish_result_kind(comp.result) == BURNISH_RESULT_FAILURE, "drop_peer: expected BURNISH_RESULT_FAILURE");
    CHECK(comp.outcome_unknown == true, "drop_peer: completion outcome_unknown MUST be true");
    CHECK(burnish_result_outcome_unknown(comp.result) == true, "drop_peer: result outcome_unknown MUST be true");
    char* fail_json = NULL;
    size_t fail_len = 0;
    CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &fail_json, &fail_len) == BURNISH_OK, "drop_peer: fail to_json failed");
    CHECK(strstr(fail_json, "\"outcome_unknown\":true") != NULL, "drop_peer: fail JSON missing outcome_unknown");
    CHECK(strstr(fail_json, "\"request_key\":\"c-ou-fail-key\"") != NULL, "drop_peer: fail JSON dropped descriptor request_key");
    burnish_string_free(fail_json);
    burnish_result_release(comp.result);

    burnish_client_close(client);
    CHECK(burnish_client_join(client) == BURNISH_OK, "drop_peer: join failed");
    CHECK(burnish_client_destroy(client) == BURNISH_OK, "drop_peer: destroy failed");
    return 0;
}

int main(int argc, char** argv) {
    if (argc >= 6 && strcmp(argv[1], "--drop-peer") == 0) {
        return run_drop_peer_check(argv[2], (uint16_t)atoi(argv[3]), argv[4], argv[5]);
    }
    if (argc < 5) {
        fprintf(stderr, "usage: %s [--drop-peer] <host> <port> <trust_pem> <credential>\n", argv[0]);
        return 2;
    }
    const char* host = argv[1];
    uint16_t port = (uint16_t)atoi(argv[2]);
    const char* trust_pem = argv[3];
    const char* credential = argv[4];

    CHECK(burnish_client_abi_version() == BURNISH_CLIENT_ABI_VERSION, "ABI version mismatch");

    /* Capture host SIGPIPE/SIGIO dispositions before any native client creation. */
    struct sigaction sa_pipe_before, sa_pipe_after;
    CHECK(sigaction(SIGPIPE, NULL, &sa_pipe_before) == 0, "sigaction SIGPIPE before failed");
#ifdef SIGIO
    struct sigaction sa_io_before, sa_io_after;
    CHECK(sigaction(SIGIO, NULL, &sa_io_before) == 0, "sigaction SIGIO before failed");
#endif

    burnish_client_options_t opts;
    burnish_client_options_init(&opts);
    opts.host = host;
    opts.port = port;
    opts.server_name = "localhost";
    opts.trust_pem_file = trust_pem;
    opts.credential = credential;
    opts.credential_len = strlen(credential);
    opts.expected_client = "c-sdk";
    opts.worker_count = 2;
    opts.active_calls = 8;
    opts.connections = 2;

    burnish_client_t* client = NULL;
    CHECK(burnish_client_create(&opts, &client) == BURNISH_OK && client != NULL, "burnish_client_create failed");
    CHECK(burnish_client_await_ready(client) == BURNISH_OK, "burnish_client_await_ready failed");
    CHECK(burnish_client_call_capacity(client) == 8, "call_capacity mismatch");

    /* Create and destroy a second overlapping client: host signal handlers MUST remain untouched. */
    burnish_client_t* client2 = NULL;
    CHECK(burnish_client_create(&opts, &client2) == BURNISH_OK && client2 != NULL, "second burnish_client_create failed");
    burnish_client_close(client2);
    CHECK(burnish_client_join(client2) == BURNISH_OK, "second burnish_client_join failed");
    CHECK(burnish_client_destroy(client2) == BURNISH_OK, "second burnish_client_destroy failed");
    CHECK(sigaction(SIGPIPE, NULL, &sa_pipe_after) == 0, "sigaction SIGPIPE mid failed");
    CHECK(sa_pipe_after.sa_handler == sa_pipe_before.sa_handler && sa_pipe_after.sa_flags == sa_pipe_before.sa_flags,
          "native client mutated host SIGPIPE handler");
#ifdef SIGIO
    CHECK(sigaction(SIGIO, NULL, &sa_io_after) == 0, "sigaction SIGIO mid failed");
    CHECK(sa_io_after.sa_handler == sa_io_before.sa_handler && sa_io_after.sa_flags == sa_io_before.sa_flags,
          "native client mutated host SIGIO handler");
#endif

    char domain_hex[33];
    CHECK(burnish_client_domain_hex(client, domain_hex) == BURNISH_OK, "domain_hex failed");
    CHECK(strlen(domain_hex) == 32, "domain_hex length != 32");

    /* 1. Pre-send RequestKey + retain + PUT + lookup_request reobservation */
    const char* auth_body = "{\"fields\":{\"name\":\"Ada\",\"rating\":98}}";
    burnish_request_t* put_auth = NULL;
    CHECK(burnish_request_mutation_json(
              client, BURNISH_OP_PUT, "author", 6, "c-auth-1", 8,
              NULL, 0, NULL, auth_body, strlen(auth_body), &put_auth) == BURNISH_OK,
          "build PUT author failed");

    size_t rk_len = 0;
    const char* rk = burnish_request_key(put_auth, &rk_len);
    CHECK(rk != NULL && rk_len == 32, "pre-send generated request_key missing");
    char saved_rk[64];
    memcpy(saved_rk, rk, rk_len);
    saved_rk[rk_len] = '\0';

    burnish_request_t* retained_auth = NULL;
    CHECK(burnish_request_retain(put_auth, &retained_auth) == BURNISH_OK && retained_auth != NULL, "burnish_request_retain failed");

    burnish_completion_t comp;
    CHECK(burnish_client_call_sync(client, &put_auth, NULL, &comp) == BURNISH_OK, "sync PUT author failed");
    CHECK(put_auth == NULL, "request handle must be NULL after consumption");
    CHECK(comp.kind == BURNISH_COMPLETION_RESULT && comp.result != NULL, "PUT result missing");
    CHECK(burnish_result_kind(comp.result) == BURNISH_RESULT_MUTATION, "expected mutation result");

    char* json_str = NULL;
    size_t json_len = 0;
    /* Passing NULL/0 for request_key MUST fall back to the result descriptor's recorded RequestKey. */
    CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &json_str, &json_len) == BURNISH_OK, "PUT to_json failed");
    CHECK(strstr(json_str, "\"status\":\"applied\"") != NULL, "PUT not applied");
    CHECK(strstr(json_str, saved_rk) != NULL, "descriptor request_key fallback missing");
    char rev_hex[65];
    char inc_hex[65];
    CHECK(extract_json_hex_field(json_str, "\"revision\":\"", rev_hex, 64), "revision missing");
    CHECK(extract_json_hex_field(json_str, "\"incarnation\":\"", inc_hex, 64), "incarnation missing");
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    /* lookup_request using retained request */
    burnish_request_t* lookup_req = NULL;
    CHECK(burnish_request_lookup(client, retained_auth, &lookup_req) == BURNISH_OK, "burnish_request_lookup failed");
    burnish_request_release(retained_auth);
    CHECK(burnish_client_call_sync(client, &lookup_req, NULL, &comp) == BURNISH_OK, "sync lookup failed");
    CHECK(comp.kind == BURNISH_COMPLETION_RESULT && comp.result != NULL, "lookup result missing");
    CHECK(burnish_result_kind(comp.result) == BURNISH_RESULT_LOOKUP, "expected lookup result");
    CHECK(burnish_result_to_json(comp.result, saved_rk, rk_len, NULL, 0, &json_str, &json_len) == BURNISH_OK, "lookup to_json failed");
    CHECK(strstr(json_str, "\"status\":\"applied\"") != NULL, "lookup did not confirm applied");
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    /* 2. PATCH with CAS revision_hex + incarnation_hex (succeeds) + stale CAS retry (rejected) + DELETE temp doc */
    const char* patch_body = "{\"fields\":{\"rating\":99}}";
    burnish_mutation_cond_t cond = { .existence = BURNISH_EXISTENCE_PRESENT, .revision_hex = rev_hex, .incarnation_hex = inc_hex, .schema_constraint_hex = NULL };
    burnish_request_t* patch_req = NULL;
    CHECK(burnish_request_mutation_json(
              client, BURNISH_OP_PATCH, "author", 6, "c-auth-1", 8,
              "c-patch-1", 9, &cond, patch_body, strlen(patch_body), &patch_req) == BURNISH_OK,
          "build PATCH failed");
    CHECK(burnish_client_call_sync(client, &patch_req, NULL, &comp) == BURNISH_OK, "sync PATCH failed");
    CHECK(comp.kind == BURNISH_COMPLETION_RESULT && comp.result != NULL, "PATCH result missing");
    CHECK(burnish_result_to_json(comp.result, "c-patch-1", 9, NULL, 0, &json_str, &json_len) == BURNISH_OK, "PATCH to_json failed");
    CHECK(strstr(json_str, "\"status\":\"applied\"") != NULL, "PATCH CAS did not apply");
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    /* Stale revision fails CAS with revision_mismatch */
    burnish_request_t* stale_req = NULL;
    CHECK(burnish_request_mutation_json(
              client, BURNISH_OP_PATCH, "author", 6, "c-auth-1", 8,
              "c-patch-2", 9, &cond, patch_body, strlen(patch_body), &stale_req) == BURNISH_OK,
          "build stale PATCH failed");
    CHECK(burnish_client_call_sync(client, &stale_req, NULL, &comp) == BURNISH_OK, "sync stale PATCH failed");
    CHECK(comp.kind == BURNISH_COMPLETION_RESULT && comp.result != NULL, "stale PATCH result missing");
    CHECK(burnish_result_to_json(comp.result, "c-patch-2", 9, NULL, 0, &json_str, &json_len) == BURNISH_OK, "stale PATCH to_json failed");
    CHECK(strstr(json_str, "\"rejection\":\"revision_mismatch\"") != NULL, "expected revision_mismatch");
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    /* PUT + DELETE temp doc */
    burnish_request_t* tmp_put = NULL;
    CHECK(burnish_request_mutation_json(
              client, BURNISH_OP_PUT, "author", 6, "c-temp-del", 10,
              "c-tmp-put", 9, NULL, auth_body, strlen(auth_body), &tmp_put) == BURNISH_OK,
          "build temp PUT failed");
    CHECK(burnish_client_call_sync(client, &tmp_put, NULL, &comp) == BURNISH_OK, "sync temp PUT failed");
    burnish_result_release(comp.result);
    burnish_request_t* tmp_del = NULL;
    CHECK(burnish_request_mutation_json(
              client, BURNISH_OP_DELETE, "author", 6, "c-temp-del", 10,
              "c-tmp-del", 9, NULL, NULL, 0, &tmp_del) == BURNISH_OK,
          "build DELETE failed");
    CHECK(burnish_client_call_sync(client, &tmp_del, NULL, &comp) == BURNISH_OK, "sync DELETE failed");
    CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &json_str, &json_len) == BURNISH_OK, "DELETE to_json failed");
    CHECK(strstr(json_str, "\"status\":\"applied\"") != NULL, "DELETE did not apply");
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    /* Point-GET (`ZS-292`): verify patched author exists with `source` and deleted temp doc returns found:false */
    const char* get_opts = "{\"mode\":\"fresh\",\"source\":{\"includes\":[\"name\",\"rating\"]}}";
    burnish_request_t* get_auth = NULL;
    CHECK(burnish_request_get_entity(client, "author", 6, "c-auth-1", 8, get_opts, strlen(get_opts), &get_auth) == BURNISH_OK, "build GET author failed");
    CHECK(burnish_client_call_sync(client, &get_auth, NULL, &comp) == BURNISH_OK, "sync GET author failed");
    CHECK(comp.kind == BURNISH_COMPLETION_RESULT && burnish_result_kind(comp.result) == BURNISH_RESULT_ENTITY, "expected BURNISH_RESULT_ENTITY");
    CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &json_str, &json_len) == BURNISH_OK, "GET author to_json failed");
    CHECK(strstr(json_str, "\"found\":true") != NULL, "GET author should be found");
    CHECK(strstr(json_str, "\"rating\":99") != NULL, "GET author should reflect patched rating");
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    burnish_request_t* get_del = NULL;
    CHECK(burnish_request_get_entity(client, "author", 6, "c-temp-del", 10, "{\"mode\":\"fresh\"}", 16, &get_del) == BURNISH_OK, "build GET deleted failed");
    CHECK(burnish_client_call_sync(client, &get_del, NULL, &comp) == BURNISH_OK, "sync GET deleted failed");
    CHECK(comp.kind == BURNISH_COMPLETION_RESULT && burnish_result_kind(comp.result) == BURNISH_RESULT_ENTITY, "expected BURNISH_RESULT_ENTITY for deleted");
    CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &json_str, &json_len) == BURNISH_OK, "GET deleted to_json failed");
    CHECK(strstr(json_str, "\"found\":false") != NULL, "GET deleted should be found:false");
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    /* 3. Explicit ingest session: begin -> append_json -> seal */
    const char* kinds[1] = { "art" };
    burnish_request_t* ing_beg = NULL;
    CHECK(burnish_request_ingest_begin(client, NULL, 0, kinds, 1, &ing_beg) == BURNISH_OK, "ingest begin build failed");
    size_t ing_id_len = 0;
    const char* ing_id_ptr = burnish_request_key(ing_beg, &ing_id_len);
    CHECK(ing_id_ptr != NULL && ing_id_len == 32, "ingest id missing");
    char ing_id[33];
    memcpy(ing_id, ing_id_ptr, 32);
    ing_id[32] = '\0';

    CHECK(burnish_client_call_sync(client, &ing_beg, NULL, &comp) == BURNISH_OK, "ingest begin call failed");
    CHECK(comp.kind == BURNISH_COMPLETION_RESULT && burnish_result_kind(comp.result) == BURNISH_RESULT_INGEST, "ingest begin result mismatch");
    CHECK(burnish_result_to_json(comp.result, ing_id, 32, domain_hex, 32, &json_str, &json_len) == BURNISH_OK, "ingest begin to_json failed");
    const char* ep_p = strstr(json_str, "\"epoch\":");
    CHECK(ep_p != NULL, "ingest begin epoch missing");
    uint64_t ing_epoch = strtoull(ep_p + strlen("\"epoch\":"), NULL, 10);
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    const char* items_json =
        "[{\"op\":\"put\",\"kind\":\"art\",\"key\":\"c-art-1\",\"fields\":{\"title\":\"zig c abi fast\",\"views\":500},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"c-auth-1\"}]}},"
        "{\"op\":\"put\",\"kind\":\"art\",\"key\":\"c-art-2\",\"fields\":{\"title\":\"zig c abi join\",\"views\":400},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"c-auth-1\"}]}}]";
    burnish_request_t* ing_ap = NULL;
    CHECK(burnish_request_ingest_append_json(client, ing_id, 32, ing_epoch, 0, 0, items_json, strlen(items_json), &ing_ap) == BURNISH_OK, "ingest append build failed");
    CHECK(burnish_client_call_sync(client, &ing_ap, NULL, &comp) == BURNISH_OK, "ingest append call failed");
    CHECK(burnish_result_to_json(comp.result, ing_id, 32, domain_hex, 32, &json_str, &json_len) == BURNISH_OK, "ingest append to_json failed");
    char chain_hex[65];
    CHECK(extract_json_hex_field(json_str, "\"chain\":\"", chain_hex, 64), "chain digest missing");
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    burnish_request_t* ing_seal = NULL;
    CHECK(burnish_request_ingest_seal(client, ing_id, 32, ing_epoch, 1, 2, chain_hex, 64, &ing_seal) == BURNISH_OK, "ingest seal build failed");
    CHECK(burnish_client_call_sync(client, &ing_seal, NULL, &comp) == BURNISH_OK, "ingest seal call failed");
    CHECK(burnish_result_to_json(comp.result, ing_id, 32, domain_hex, 32, &json_str, &json_len) == BURNISH_OK, "ingest seal to_json failed");
    CHECK(strstr(json_str, "\"complete\":true") != NULL, "ingest seal not complete");
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    /* Query sealed ingest session via burnish_request_ingest_get + open & cancel a second session via burnish_request_ingest_cancel */
    burnish_request_t* ing_get = NULL;
    CHECK(burnish_request_ingest_get(client, ing_id, 32, 0, false, 0, &ing_get) == BURNISH_OK, "ingest get build failed");
    CHECK(burnish_client_call_sync(client, &ing_get, NULL, &comp) == BURNISH_OK, "ingest get call failed");
    CHECK(burnish_result_kind(comp.result) == BURNISH_RESULT_INGEST, "ingest get result kind mismatch");
    burnish_result_release(comp.result);

    burnish_request_t* ing_beg2 = NULL;
    CHECK(burnish_request_ingest_begin(client, NULL, 0, kinds, 1, &ing_beg2) == BURNISH_OK, "ingest begin2 failed");
    size_t ing2_len = 0;
    const char* ing2_ptr = burnish_request_key(ing_beg2, &ing2_len);
    CHECK(ing2_ptr != NULL && ing2_len == 32, "ingest2 id missing");
    char ing2_id[33];
    memcpy(ing2_id, ing2_ptr, 32);
    ing2_id[32] = '\0';
    CHECK(burnish_client_call_sync(client, &ing_beg2, NULL, &comp) == BURNISH_OK, "ingest begin2 call failed");
    CHECK(burnish_result_to_json(comp.result, ing2_id, 32, domain_hex, 32, &json_str, &json_len) == BURNISH_OK, "ingest begin2 to_json failed");
    const char* ep2_p = strstr(json_str, "\"epoch\":");
    CHECK(ep2_p != NULL, "ingest begin2 epoch missing");
    uint64_t ing2_epoch = strtoull(ep2_p + strlen("\"epoch\":"), NULL, 10);
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    burnish_request_t* ing_can = NULL;
    CHECK(burnish_request_ingest_cancel(client, ing2_id, 32, ing2_epoch, &ing_can) == BURNISH_OK, "ingest cancel build failed");
    CHECK(burnish_client_call_sync(client, &ing_can, NULL, &comp) == BURNISH_OK, "ingest cancel call failed");
    CHECK(burnish_result_kind(comp.result) == BURNISH_RESULT_INGEST, "ingest cancel kind mismatch");
    burnish_result_release(comp.result);

    /* 4. JSON Query DSL Search + Relation Join + Paging + Async Observer(completed, closed) */
    const char* search_dsl =
        "{\"kinds\":[\"art\"],\"query\":{\"term\":{\"field\":\"title\",\"value\":\"zig\"}},"
        "\"filter\":{\"relation\":{\"field\":\"by_author\",\"direction\":\"outgoing\",\"targets\":[\"author\"]}},"
        "\"mode\":\"fresh\",\"limit\":1,\"page\":{\"lifetime_ms\":30000}}";
    burnish_request_t* sreq = NULL;
    CHECK(burnish_request_search_json(client, search_dsl, strlen(search_dsl), &sreq) == BURNISH_OK, "search build failed");
    CHECK(burnish_client_call_sync(client, &sreq, NULL, &comp) == BURNISH_OK, "search call failed");
    CHECK(comp.kind == BURNISH_COMPLETION_RESULT && burnish_result_kind(comp.result) == BURNISH_RESULT_SEARCH, "search result mismatch");
    CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &json_str, &json_len) == BURNISH_OK, "search to_json failed");
    CHECK(strstr(json_str, "\"count\":2") != NULL, "expected count 2");
    const char* cur_p = strstr(json_str, "\"cursor\":\"");
    CHECK(cur_p != NULL, "page cursor missing");
    cur_p += strlen("\"cursor\":\"");
    const char* cur_end = strchr(cur_p, '"');
    CHECK(cur_end != NULL && cur_end > cur_p, "page cursor unterminated");
    size_t cur_len = (size_t)(cur_end - cur_p);
    char* cur_hex = (char*)malloc(cur_len + 1);
    CHECK(cur_hex != NULL, "oom");
    memcpy(cur_hex, cur_p, cur_len);
    cur_hex[cur_len] = '\0';
    burnish_string_free(json_str);
    burnish_result_release(comp.result);

    /* Next page + close page */
    burnish_request_t* nreq = NULL;
    CHECK(burnish_request_next_page(client, cur_hex, cur_len, 2, 1, &nreq) == BURNISH_OK, "next_page build failed");
    CHECK(burnish_client_call_sync(client, &nreq, NULL, &comp) == BURNISH_OK, "next_page call failed");
    burnish_result_release(comp.result);

    burnish_request_t* creq = NULL;
    CHECK(burnish_request_close_page(client, cur_hex, cur_len, &creq) == BURNISH_OK, "close_page build failed");
    free(cur_hex);
    CHECK(burnish_client_call_sync(client, &creq, NULL, &comp) == BURNISH_OK, "close_page call failed");
    CHECK(burnish_result_kind(comp.result) == BURNISH_RESULT_PAGE_CLOSED, "expected page_closed");
    burnish_result_release(comp.result);

    /* Async submit with Observer(context, completed, closed) + Ticket + auto_reobserve */
    async_state_t ast = {
        .mu = PTHREAD_MUTEX_INITIALIZER,
        .cv = PTHREAD_COND_INITIALIZER,
        .got_completed = false,
        .got_closed = false,
        .result_kind = BURNISH_RESULT_UNKNOWN,
        .closed_ticket = { {0}, 0 },
    };
    burnish_request_t* rreq = NULL;
    CHECK(burnish_request_routes(client, &rreq) == BURNISH_OK, "routes build failed");
    burnish_call_options_t copts;
    burnish_call_options_init(&copts);
    copts.auto_reobserve = true;
    burnish_observer_t obs = { .context = &ast, .completed = on_completed, .closed = on_closed };
    burnish_ticket_t ticket;
    CHECK(burnish_client_submit(client, &rreq, &copts, obs, &ticket) == BURNISH_OK, "async submit failed");
    CHECK(rreq == NULL, "async submit did not NULL request handle");

    pthread_mutex_lock(&ast.mu);
    while (!ast.got_closed) {
        pthread_cond_wait(&ast.cv, &ast.mu);
    }
    pthread_mutex_unlock(&ast.mu);
    CHECK(ast.got_completed && ast.got_closed, "observer callbacks did not both fire");
    CHECK(ast.result_kind == BURNISH_RESULT_ROUTES, "async routes result mismatch");
    CHECK(ast.closed_ticket.ordinal == ticket.ordinal, "closed ticket ordinal mismatch");

    /* Statistics check */
    burnish_statistics_t stats;
    CHECK(burnish_client_statistics(client, &stats) == BURNISH_OK, "statistics failed");
    CHECK(stats.sent_frames > 0 && stats.received_frames > 0, "expected non-zero SDK frames");

    /* 4b. Extended bulk (`clear`, `reference_edits`, `ttl_ms`) + data-lifecycle `by_query` (`ZS-319`) */
    {
        burnish_request_t* ext_beg = NULL;
        CHECK(burnish_request_ingest_begin(client, NULL, 0, kinds, 1, &ext_beg) == BURNISH_OK, "ext ingest begin build failed");
        size_t ext_id_len = 0;
        const char* ext_id_ptr = burnish_request_key(ext_beg, &ext_id_len);
        CHECK(ext_id_ptr != NULL && ext_id_len == 32, "ext ingest id missing");
        char ext_id[33];
        memcpy(ext_id, ext_id_ptr, 32);
        ext_id[32] = '\0';
        CHECK(burnish_client_call_sync(client, &ext_beg, NULL, &comp) == BURNISH_OK, "ext ingest begin call failed");
        CHECK(burnish_result_to_json(comp.result, ext_id, 32, domain_hex, 32, &json_str, &json_len) == BURNISH_OK, "ext ingest begin to_json failed");
        const char* ext_ep_p = strstr(json_str, "\"epoch\":");
        CHECK(ext_ep_p != NULL, "ext ingest epoch missing");
        uint64_t ext_epoch = strtoull(ext_ep_p + strlen("\"epoch\":"), NULL, 10);
        burnish_string_free(json_str);
        burnish_result_release(comp.result);

        const char* ext_items =
            "[{\"op\":\"put\",\"kind\":\"art\",\"key\":\"c-ext-1\",\"fields\":{\"title\":\"cextinitial\",\"views\":123},"
            "\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"c-auth-1\"}]}},"
            "{\"op\":\"patch\",\"kind\":\"art\",\"key\":\"c-ext-1\",\"fields\":{\"title\":\"cextpatched\"},"
            "\"clear\":[\"views\"],\"reference_edits\":[{\"field\":\"by_author\",\"target\":{\"kind\":\"author\",\"key\":\"c-auth-1\"},\"present\":false}],"
            "\"ttl_ms\":600000}]";
        burnish_request_t* ext_ap = NULL;
        CHECK(burnish_request_ingest_append_json(client, ext_id, 32, ext_epoch, 0, 0, ext_items, strlen(ext_items), &ext_ap) == BURNISH_OK, "ext ingest append build failed");
        CHECK(burnish_client_call_sync(client, &ext_ap, NULL, &comp) == BURNISH_OK, "ext ingest append call failed");
        CHECK(burnish_result_to_json(comp.result, ext_id, 32, domain_hex, 32, &json_str, &json_len) == BURNISH_OK, "ext ingest append to_json failed");
        char ext_chain[65];
        CHECK(extract_json_hex_field(json_str, "\"chain\":\"", ext_chain, 64), "ext chain digest missing");
        burnish_string_free(json_str);
        burnish_result_release(comp.result);

        burnish_request_t* ext_seal = NULL;
        CHECK(burnish_request_ingest_seal(client, ext_id, 32, ext_epoch, 1, 2, ext_chain, 64, &ext_seal) == BURNISH_OK, "ext ingest seal build failed");
        CHECK(burnish_client_call_sync(client, &ext_seal, NULL, &comp) == BURNISH_OK, "ext ingest seal call failed");
        CHECK(burnish_result_to_json(comp.result, ext_id, 32, domain_hex, 32, &json_str, &json_len) == BURNISH_OK, "ext ingest seal to_json failed");
        CHECK(strstr(json_str, "\"complete\":true") != NULL, "ext ingest seal not complete");
        burnish_string_free(json_str);
        burnish_result_release(comp.result);

        burnish_request_t* get_ext = NULL;
        CHECK(burnish_request_get_entity(client, "art", 3, "c-ext-1", 7, "{\"mode\":\"fresh\"}", 16, &get_ext) == BURNISH_OK, "get ext build failed");
        CHECK(burnish_client_call_sync(client, &get_ext, NULL, &comp) == BURNISH_OK, "get ext call failed");
        CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &json_str, &json_len) == BURNISH_OK, "get ext to_json failed");
        CHECK(strstr(json_str, "\"found\":true") != NULL, "ext doc not found");
        CHECK(strstr(json_str, "cextpatched") != NULL, "ext doc title not patched");
        CHECK(strstr(json_str, "\"views\":") == NULL, "ext bulk clear did not clear views");
        burnish_string_free(json_str);
        burnish_result_release(comp.result);

        /* update_by_query + get_by_query */
        const char* ubq_body =
            "{\"kinds\":[\"art\"],\"query\":{\"term\":{\"field\":\"title\",\"value\":\"cextpatched\"}},"
            "\"mode\":\"fresh\",\"wait_terminal\":true,\"patch\":{\"fields\":{\"views\":777}}}";
        burnish_request_t* ubq_req = NULL;
        CHECK(burnish_request_update_by_query_json(client, NULL, 0, ubq_body, strlen(ubq_body), &ubq_req) == BURNISH_OK, "ubq build failed");
        size_t ubq_id_len = 0;
        const char* ubq_id_ptr = burnish_request_key(ubq_req, &ubq_id_len);
        CHECK(ubq_id_ptr != NULL && ubq_id_len == 32, "ubq pre-send id missing");
        char ubq_id[33];
        memcpy(ubq_id, ubq_id_ptr, 32);
        ubq_id[32] = '\0';

        CHECK(burnish_client_call_sync(client, &ubq_req, NULL, &comp) == BURNISH_OK, "ubq call failed");
        CHECK(comp.kind == BURNISH_COMPLETION_RESULT && burnish_result_kind(comp.result) == BURNISH_RESULT_BY_QUERY, "expected BURNISH_RESULT_BY_QUERY");
        CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &json_str, &json_len) == BURNISH_OK, "ubq to_json failed");
        CHECK(strstr(json_str, "\"phase\":\"completed\"") != NULL, "ubq did not complete");
        CHECK(strstr(json_str, "\"succeeded\":1") != NULL, "ubq expected succeeded:1");
        burnish_string_free(json_str);
        burnish_result_release(comp.result);

        burnish_request_t* gbq_req = NULL;
        CHECK(burnish_request_by_query_get(client, ubq_id, 32, true, &gbq_req) == BURNISH_OK, "gbq build failed");
        CHECK(burnish_client_call_sync(client, &gbq_req, NULL, &comp) == BURNISH_OK, "gbq call failed");
        CHECK(comp.kind == BURNISH_COMPLETION_RESULT && burnish_result_kind(comp.result) == BURNISH_RESULT_BY_QUERY, "gbq expected BURNISH_RESULT_BY_QUERY");
        CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &json_str, &json_len) == BURNISH_OK, "gbq to_json failed");
        CHECK(strstr(json_str, "\"terminal\":true") != NULL, "gbq expected terminal:true");
        burnish_string_free(json_str);
        burnish_result_release(comp.result);

        burnish_request_t* get_upd = NULL;
        CHECK(burnish_request_get_entity(client, "art", 3, "c-ext-1", 7, "{\"mode\":\"fresh\"}", 16, &get_upd) == BURNISH_OK, "get upd build failed");
        CHECK(burnish_client_call_sync(client, &get_upd, NULL, &comp) == BURNISH_OK, "get upd call failed");
        CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &json_str, &json_len) == BURNISH_OK, "get upd to_json failed");
        CHECK(strstr(json_str, "\"views\":777") != NULL, "update_by_query did not set views=777");
        burnish_string_free(json_str);
        burnish_result_release(comp.result);

        /* delete_by_query + cancel_by_query */
        const char* dbq_body =
            "{\"kinds\":[\"art\"],\"query\":{\"term\":{\"field\":\"title\",\"value\":\"cextpatched\"}},"
            "\"mode\":\"fresh\",\"wait_terminal\":true}";
        burnish_request_t* dbq_req = NULL;
        CHECK(burnish_request_delete_by_query_json(client, NULL, 0, dbq_body, strlen(dbq_body), &dbq_req) == BURNISH_OK, "dbq build failed");
        size_t dbq_id_len = 0;
        const char* dbq_id_ptr = burnish_request_key(dbq_req, &dbq_id_len);
        CHECK(dbq_id_ptr != NULL && dbq_id_len == 32, "dbq pre-send id missing");
        char dbq_id[33];
        memcpy(dbq_id, dbq_id_ptr, 32);
        dbq_id[32] = '\0';

        CHECK(burnish_client_call_sync(client, &dbq_req, NULL, &comp) == BURNISH_OK, "dbq call failed");
        CHECK(comp.kind == BURNISH_COMPLETION_RESULT && burnish_result_kind(comp.result) == BURNISH_RESULT_BY_QUERY, "dbq expected BURNISH_RESULT_BY_QUERY");
        CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &json_str, &json_len) == BURNISH_OK, "dbq to_json failed");
        CHECK(strstr(json_str, "\"phase\":\"completed\"") != NULL, "dbq did not complete");
        CHECK(strstr(json_str, "\"succeeded\":1") != NULL, "dbq expected succeeded:1");
        burnish_string_free(json_str);
        burnish_result_release(comp.result);

        burnish_request_t* cbq_req = NULL;
        CHECK(burnish_request_by_query_cancel(client, dbq_id, 32, &cbq_req) == BURNISH_OK, "cbq build failed");
        CHECK(burnish_client_call_sync(client, &cbq_req, NULL, &comp) == BURNISH_OK, "cbq call failed");
        CHECK(comp.kind == BURNISH_COMPLETION_RESULT && burnish_result_kind(comp.result) == BURNISH_RESULT_BY_QUERY, "cbq expected BURNISH_RESULT_BY_QUERY");
        burnish_result_release(comp.result);

        burnish_request_t* get_gone = NULL;
        CHECK(burnish_request_get_entity(client, "art", 3, "c-ext-1", 7, "{\"mode\":\"fresh\"}", 16, &get_gone) == BURNISH_OK, "get gone build failed");
        CHECK(burnish_client_call_sync(client, &get_gone, NULL, &comp) == BURNISH_OK, "get gone call failed");
        CHECK(burnish_result_to_json(comp.result, NULL, 0, NULL, 0, &json_str, &json_len) == BURNISH_OK, "get gone to_json failed");
        CHECK(strstr(json_str, "\"found\":false") != NULL, "delete_by_query did not delete c-ext-1");
        burnish_string_free(json_str);
        burnish_result_release(comp.result);
    }

    /* 5. Intentional Lease-Leak Guard Test: hold a Result across close+join -> destroy MUST return BURNISH_ERR_LEAKED_LEASES,
     *    then releasing the Result allows retry destroy to return BURNISH_OK with 0 leaks. */
    burnish_request_t* leak_req = NULL;
    CHECK(burnish_request_routes(client, &leak_req) == BURNISH_OK, "leak test routes build failed");
    CHECK(burnish_client_call_sync(client, &leak_req, NULL, &comp) == BURNISH_OK, "leak test routes call failed");
    burnish_result_t* held_result = comp.result;
    CHECK(held_result != NULL, "held_result missing");

    burnish_client_close(client);
    CHECK(burnish_client_join(client) == BURNISH_OK, "burnish_client_join failed");
    CHECK(burnish_client_destroy(client) == BURNISH_ERR_LEAKED_LEASES, "destroy MUST fail with BURNISH_ERR_LEAKED_LEASES while result is held");

    burnish_result_release(held_result);
    CHECK(burnish_client_destroy(client) == BURNISH_OK, "retry burnish_client_destroy after release failed");

    /* Host SIGPIPE/SIGIO dispositions MUST still match pre-create values after all clients are destroyed. */
    CHECK(sigaction(SIGPIPE, NULL, &sa_pipe_after) == 0, "sigaction SIGPIPE after failed");
    CHECK(sa_pipe_after.sa_handler == sa_pipe_before.sa_handler && sa_pipe_after.sa_flags == sa_pipe_before.sa_flags,
          "host SIGPIPE handler corrupted after destroy");
#ifdef SIGIO
    CHECK(sigaction(SIGIO, NULL, &sa_io_after) == 0, "sigaction SIGIO after failed");
    CHECK(sa_io_after.sa_handler == sa_io_before.sa_handler && sa_io_after.sa_flags == sa_io_before.sa_flags,
          "host SIGIO handler corrupted after destroy");
#endif
    return 0;
}
