/*
 * Burnish Native Query Plugin C ABI (v1)
 *
 * Trusted operator-configured dynamic plugins (.so / .dylib) loaded strictly
 * inside the Burnish product layer (`src/product/query/plugin_loader.zig`).
 * `src/core/` never links libc or dlopen.
 *
 * Required exported symbol:
 *   const burnish_plugin_descriptor_v1 *burnish_plugin_describe_v1(void);
 *
 * Contract:
 *   - All returned descriptors, names, and function pointers must remain valid
 *     for the entire lifetime of the loaded dynamic library.
 *   - `score` and `explain` callbacks MUST be pure, thread-safe, and never
 *     retain borrowed input pointers past return.
 *   - Similarity `score` MUST return a finite nonnegative float; NaN/Inf/<0
 *     causes fail-closed query rejection (`InvalidScore`).
 *   - Model `score` MUST fill every slot of `out_scores[0..row_count]` with
 *     finite floats and cooperatively call `control->charge(control->ctx, units)`.
 */
#ifndef BURNISH_PLUGIN_H
#define BURNISH_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BURNISH_PLUGIN_ABI_VERSION 1u

/* Status / error codes returned by plugin callbacks. */
typedef enum burnish_plugin_status_v1 {
    BURNISH_PLUGIN_OK = 0,
    BURNISH_PLUGIN_ERR_FAILED = 1,
    BURNISH_PLUGIN_ERR_INVALID_INPUT = 2,
    BURNISH_PLUGIN_ERR_OOM = 3,
    BURNISH_PLUGIN_ERR_CANCELLED = 4,
    BURNISH_PLUGIN_ERR_COMPLEXITY = 5,
    BURNISH_PLUGIN_ERR_INVALID_EXPLANATION = 6
} burnish_plugin_status_v1;

typedef enum burnish_similarity_kind_v1 {
    BURNISH_SIM_TERM = 0,
    BURNISH_SIM_PHRASE = 1,
    BURNISH_SIM_SPAN = 2
} burnish_similarity_kind_v1;

typedef struct burnish_bytes_v1 {
    const uint8_t *ptr;
    size_t len;
} burnish_bytes_v1;

typedef struct burnish_similarity_term_v1 {
    const uint8_t *text_ptr;
    size_t text_len;
    uint64_t doc_freq;
    uint64_t total_term_freq;
    uint8_t has_total_term_freq;
    uint8_t has_field;
    uint16_t field;
    uint8_t _reserved[4];
} burnish_similarity_term_v1;

typedef struct burnish_similarity_inputs_v1 {
    uint32_t struct_size;
    uint8_t kind; /* burnish_similarity_kind_v1 */
    uint8_t has_sum_doc_freq;
    uint16_t field;
    uint64_t documents;
    uint64_t max_doc;
    uint64_t sum_doc_freq;
    uint64_t total_tokens;
    const burnish_similarity_term_v1 *terms;
    size_t term_count;
    const burnish_similarity_term_v1 *physical_terms;
    size_t physical_term_count;
    float idf;
    float average_length;
    float frequency;
    uint32_t length;
} burnish_similarity_inputs_v1;

typedef struct burnish_explain_sink_v1 {
    void *ctx;
    /* Emit one bounded explanation factor. Returns BURNISH_PLUGIN_OK (0) on success. */
    int32_t (*add_factor)(void *ctx, float value, const char *label_ptr, size_t label_len);
} burnish_explain_sink_v1;

typedef struct burnish_similarity_v1 {
    uint32_t struct_size;
    uint8_t requires_ttf;
    uint8_t requires_collection_stats;
    uint8_t _reserved[2];
    const char *name;
    uint64_t version;
    void *(*create_instance)(void);
    void (*destroy_instance)(void *instance);
    float (*score)(
        void *instance,
        const uint8_t *context_ptr,
        size_t context_len,
        const burnish_similarity_inputs_v1 *inputs
    );
    int32_t (*explain)(
        void *instance,
        const uint8_t *context_ptr,
        size_t context_len,
        const burnish_similarity_inputs_v1 *inputs,
        const burnish_explain_sink_v1 *sink
    );
} burnish_similarity_v1;

typedef enum burnish_model_value_kind_v1 {
    BURNISH_VALUE_NULL = 0,
    BURNISH_VALUE_U64 = 1,
    BURNISH_VALUE_I64 = 2,
    BURNISH_VALUE_F64 = 3,
    BURNISH_VALUE_BOOL = 4,
    BURNISH_VALUE_BYTES = 5,
    BURNISH_VALUE_TEXT_ARRAY = 6,
    BURNISH_VALUE_DENSE_VECTOR = 7,
    BURNISH_VALUE_SPARSE_VECTOR = 8,
    BURNISH_VALUE_MULTI_DENSE_VECTOR = 9
} burnish_model_value_kind_v1;

typedef struct burnish_model_value_v1 {
    uint8_t kind; /* burnish_model_value_kind_v1 */
    uint8_t bool_val;
    uint8_t _reserved[2];
    uint32_t rows; /* Used for BURNISH_VALUE_MULTI_DENSE_VECTOR */
    uint64_t u64_val;
    /* Saturated to [INT64_MIN, INT64_MAX] when the source scalar is a 128-bit integer. */
    int64_t i64_val;
    /* Always populated for numeric & boolean kinds (BURNISH_VALUE_U64, BURNISH_VALUE_I64, BURNISH_VALUE_F64, BURNISH_VALUE_BOOL). */
    double f64_val;
    const uint8_t *bytes_ptr;
    size_t bytes_len;
    const burnish_bytes_v1 *texts;
    size_t text_count;
    const float *floats;
    size_t float_count;
    const uint32_t *sparse_indices;
    size_t sparse_count;
} burnish_model_value_v1;

typedef struct burnish_model_row_v1 {
    const char *kind_ptr;
    size_t kind_len;
    const char *key_ptr;
    size_t key_len;
    float base_score;
    float score;
    const burnish_model_value_v1 *values;
    size_t value_count;
} burnish_model_row_v1;

typedef struct burnish_model_control_v1 {
    void *ctx;
    /* Charge `units` work units and check cancellation. Returns BURNISH_PLUGIN_OK (0) on success. */
    int32_t (*charge)(void *ctx, size_t units);
} burnish_model_control_v1;

typedef struct burnish_model_v1 {
    uint32_t struct_size;
    uint32_t _reserved;
    const char *name;
    uint64_t version;
    const uint8_t *default_context_ptr;
    size_t default_context_len;
    void *(*create_instance)(void);
    void (*destroy_instance)(void *instance);
    int32_t (*score)(
        void *instance,
        const uint8_t *reg_ctx_ptr,
        size_t reg_ctx_len,
        const uint8_t *stage_ctx_ptr,
        size_t stage_ctx_len,
        const burnish_model_row_v1 *rows,
        size_t row_count,
        float *out_scores,
        const burnish_model_control_v1 *control
    );
} burnish_model_v1;

typedef struct burnish_plugin_descriptor_v1 {
    uint32_t abi_version;
    uint32_t struct_size;
    const char *plugin_name;
    uint32_t similarity_count;
    uint32_t model_count;
    const burnish_similarity_v1 *similarities;
    const burnish_model_v1 *models;
} burnish_plugin_descriptor_v1;

/* Entry symbol exported by every Burnish native query plugin. */
typedef const burnish_plugin_descriptor_v1 *(*burnish_plugin_describe_v1_fn)(void);

#ifdef __cplusplus
}
#endif

#endif /* BURNISH_PLUGIN_H */
