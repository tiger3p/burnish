#include "wimble_tokenizer_plugin.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

typedef struct tok_state {
    uint8_t strip_char;
} tok_state;

static void *tok_create(void) {
    tok_state *st = (tok_state *)malloc(sizeof(tok_state));
    if (!st) return NULL;
    st->strip_char = '-';
    return st;
}

static void tok_destroy(void *instance) {
    free(instance);
}

static int is_delim(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '/' || c == ';' || c == '-';
}

static int bytes_eq(const uint8_t *ptr, size_t len, const char *lit) {
    size_t n = strlen(lit);
    return len == n && ptr != NULL && memcmp(ptr, lit, n) == 0;
}

/* Domain tokenizer for medical/patent codes (e.g., "PAT-2026/US12345;SKIP;Acetaminophen-500mg"). */
static int32_t domain_tokenize(
    void *instance,
    const uint8_t *input_ptr,
    size_t input_len,
    const wimble_token_sink_v1 *sink
) {
    const tok_state *st = (const tok_state *)instance;
    if (!st || !sink || !sink->emit || !sink->set_end) return WIMBLE_TOK_ERR_FAILED;

    if (bytes_eq(input_ptr, input_len, "__fail__")) return WIMBLE_TOK_ERR_FAILED;
    if (bytes_eq(input_ptr, input_len, "__bad_offset__")) {
        return sink->emit(sink->ctx, (const uint8_t *)"x", 1, 1, 1, 0, (uint32_t)(input_len + 5), 1);
    }
    if (bytes_eq(input_ptr, input_len, "__bad_utf8__")) {
        const uint8_t bad[1] = { 0xff };
        return sink->emit(sink->ctx, bad, 1, 1, 1, 0, 1, 0);
    }

    size_t i = 0;
    uint32_t gap = 0;
    while (i < input_len) {
        while (i < input_len && is_delim(input_ptr[i])) i++;
        if (i >= input_len) break;
        size_t start = i;
        while (i < input_len && !is_delim(input_ptr[i])) i++;
        size_t tok_len = i - start;

        /* Skip domain stop-token "SKIP" while preserving Lucene position gap! */
        if (tok_len == 4 && memcmp(input_ptr + start, "SKIP", 4) == 0) {
            gap += 1;
            continue;
        }

        /* Emit lowercased ASCII copy via a stack buffer to verify host copies immediately. */
        uint8_t stack_buf[256];
        uint8_t *buf = tok_len <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(tok_len);
        if (!buf) return WIMBLE_TOK_ERR_OOM;
        uint8_t exact = 1;
        for (size_t k = 0; k < tok_len; ++k) {
            uint8_t ch = input_ptr[start + k];
            uint8_t lo = (ch >= 'A' && ch <= 'Z') ? (uint8_t)(ch + ('a' - 'A')) : ch;
            if (lo != ch) exact = 0;
            buf[k] = lo;
        }
        int32_t rc = sink->emit(sink->ctx, buf, tok_len, 1 + gap, 1, (uint32_t)start, (uint32_t)i, exact);
        gap = 0;
        /* Poison stack buffer immediately after emit to prove host copied text bytes! */
        memset(buf, 'X', tok_len);
        if (buf != stack_buf) free(buf);
        if (rc != WIMBLE_TOK_OK) return rc;
    }

    return sink->set_end(sink->ctx, (uint32_t)input_len, gap);
}

static int32_t domain_normalize(
    void *instance,
    const uint8_t *context_ptr,
    size_t context_len,
    const uint8_t *input_ptr,
    size_t input_len,
    const wimble_normalize_sink_v1 *sink
) {
    const tok_state *st = (const tok_state *)instance;
    if (!st || !sink || !sink->set_output) return WIMBLE_TOK_ERR_FAILED;
    if (bytes_eq(input_ptr, input_len, "__bad_utf8__")) {
        const uint8_t bad[1] = { 0xff };
        return sink->set_output(sink->ctx, bad, 1);
    }
    uint8_t strip = (context_len >= 1 && context_ptr != NULL) ? context_ptr[0] : st->strip_char;
    uint8_t *out = input_len > 0 ? (uint8_t *)malloc(input_len) : NULL;
    if (input_len > 0 && !out) return WIMBLE_TOK_ERR_OOM;
    size_t out_len = 0;
    for (size_t i = 0; i < input_len; ++i) {
        uint8_t ch = input_ptr[i];
        if (ch == strip) continue;
        out[out_len++] = (ch >= 'A' && ch <= 'Z') ? (uint8_t)(ch + ('a' - 'A')) : ch;
    }
    int32_t rc = sink->set_output(sink->ctx, out, out_len);
    free(out);
    return rc;
}

static const uint8_t k_norm_ctx[] = "-";

static const wimble_tokenizer_v1 k_tokenizers[] = {
    {
        .struct_size = sizeof(wimble_tokenizer_v1),
        .version = 1,
        .identity_normalizer = 0,
        ._reserved = {0, 0, 0, 0, 0, 0, 0},
        .id = "domain_patent_c",
        .default_normalizer_context_ptr = k_norm_ctx,
        .default_normalizer_context_len = sizeof(k_norm_ctx) - 1,
        .create_instance = tok_create,
        .destroy_instance = tok_destroy,
        .tokenize = domain_tokenize,
        .normalize = domain_normalize,
    },
};

static const wimble_tokenizer_plugin_descriptor_v1 k_descriptor = {
    .abi_version = WIMBLE_TOKENIZER_PLUGIN_ABI_VERSION,
    .struct_size = sizeof(wimble_tokenizer_plugin_descriptor_v1),
    .plugin_name = "wimble-sample-tokenizer-plugin",
    .tokenizer_count = 1,
    ._reserved = 0,
    .tokenizers = k_tokenizers,
};

const wimble_tokenizer_plugin_descriptor_v1 *wimble_tokenizer_plugin_describe_v1(void) {
    return &k_descriptor;
}
