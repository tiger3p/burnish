#include "burnish_plugin.h"

#include <math.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

typedef struct sim_state {
    float base_weight;
} sim_state;

static void *sim_create(void) {
    sim_state *st = (sim_state *)malloc(sizeof(sim_state));
    if (!st) return NULL;
    st->base_weight = 2.5f;
    return st;
}

static void sim_destroy(void *instance) {
    free(instance);
}

static int ctx_eq(const uint8_t *ptr, size_t len, const char *lit) {
    size_t n = strlen(lit);
    return len == n && ptr != NULL && memcmp(ptr, lit, n) == 0;
}

static float sim_score(
    void *instance,
    const uint8_t *context_ptr,
    size_t context_len,
    const burnish_similarity_inputs_v1 *inputs
) {
    const sim_state *st = (const sim_state *)instance;
    if (!st || !inputs || inputs->struct_size != sizeof(burnish_similarity_inputs_v1)) {
        return NAN;
    }
    if (ctx_eq(context_ptr, context_len, "nan")) return NAN;
    if (ctx_eq(context_ptr, context_len, "neg")) return -1.0f;

    float mul = (context_len >= 1 && context_ptr != NULL) ? (float)context_ptr[0] : 1.0f;
    float avg = inputs->average_length > 0.0f ? inputs->average_length : 1.0f;
    float len_norm = 1.0f + ((float)inputs->length / avg);
    return st->base_weight * mul * inputs->frequency * (1.0f + inputs->idf) / len_norm;
}

static int32_t sim_explain(
    void *instance,
    const uint8_t *context_ptr,
    size_t context_len,
    const burnish_similarity_inputs_v1 *inputs,
    const burnish_explain_sink_v1 *sink
) {
    const sim_state *st = (const sim_state *)instance;
    if (!st || !inputs || !sink || !sink->add_factor) return BURNISH_PLUGIN_ERR_FAILED;
    if (ctx_eq(context_ptr, context_len, "fail")) return BURNISH_PLUGIN_ERR_FAILED;
    if (ctx_eq(context_ptr, context_len, "invalid")) {
        return sink->add_factor(sink->ctx, NAN, "bad", 3);
    }

    int32_t rc = sink->add_factor(sink->ctx, inputs->frequency, "c_plugin_frequency", 18);
    if (rc != BURNISH_PLUGIN_OK) return rc;
    rc = sink->add_factor(sink->ctx, inputs->idf, "c_plugin_idf", 12);
    if (rc != BURNISH_PLUGIN_OK) return rc;
    rc = sink->add_factor(sink->ctx, st->base_weight, "c_plugin_base_weight", 20);
    if (rc != BURNISH_PLUGIN_OK) return rc;
    if (inputs->term_count > 0 && inputs->terms != NULL && inputs->terms[0].has_total_term_freq) {
        rc = sink->add_factor(sink->ctx, (float)inputs->terms[0].total_term_freq, "c_plugin_ttf", 12);
        if (rc != BURNISH_PLUGIN_OK) return rc;
    }
    return BURNISH_PLUGIN_OK;
}

typedef struct model_state {
    float bias;
} model_state;

static void *model_create(void) {
    model_state *st = (model_state *)malloc(sizeof(model_state));
    if (!st) return NULL;
    st->bias = 10.0f;
    return st;
}

static void model_destroy(void *instance) {
    free(instance);
}

typedef struct thread_charge_arg {
    const burnish_model_control_v1 *control;
    size_t units;
    int32_t rc;
} thread_charge_arg;

static void *thread_charge_worker(void *raw) {
    thread_charge_arg *arg = (thread_charge_arg *)raw;
    arg->rc = arg->control->charge(arg->control->ctx, arg->units);
    return NULL;
}

static int32_t model_score(
    void *instance,
    const uint8_t *reg_ctx_ptr,
    size_t reg_ctx_len,
    const uint8_t *stage_ctx_ptr,
    size_t stage_ctx_len,
    const burnish_model_row_v1 *rows,
    size_t row_count,
    float *out_scores,
    const burnish_model_control_v1 *control
) {
    const model_state *st = (const model_state *)instance;
    if (!st || !control || !control->charge) return BURNISH_PLUGIN_ERR_FAILED;
    if (!ctx_eq(reg_ctx_ptr, reg_ctx_len, "c-reg-v1")) return BURNISH_PLUGIN_ERR_INVALID_INPUT;

    if (ctx_eq(stage_ctx_ptr, stage_ctx_len, "threaded_charge")) {
        thread_charge_arg arg = { .control = control, .units = 50, .rc = BURNISH_PLUGIN_OK };
        pthread_t th;
        if (pthread_create(&th, NULL, thread_charge_worker, &arg) != 0) return BURNISH_PLUGIN_ERR_FAILED;
        pthread_join(th, NULL);
        if (arg.rc != BURNISH_PLUGIN_OK) return arg.rc;
        for (size_t i = 0; i < row_count; ++i) out_scores[i] = st->bias + rows[i].base_score;
        return BURNISH_PLUGIN_OK;
    }
    if (ctx_eq(stage_ctx_ptr, stage_ctx_len, "threaded_burn")) {
        thread_charge_arg arg = { .control = control, .units = 1000000000ull, .rc = BURNISH_PLUGIN_OK };
        pthread_t th;
        if (pthread_create(&th, NULL, thread_charge_worker, &arg) != 0) return BURNISH_PLUGIN_ERR_FAILED;
        pthread_join(th, NULL);
        for (size_t i = 0; i < row_count; ++i) out_scores[i] = 1.0f;
        /* Even if plugin returns OK, host bridge must surface the thread's budget failure. */
        return BURNISH_PLUGIN_OK;
    }
    if (ctx_eq(stage_ctx_ptr, stage_ctx_len, "unfilled")) {
        /* Intentionally leave out_scores unwritten to verify NaN pre-fill fail-closed guard. */
        return BURNISH_PLUGIN_OK;
    }

    if (ctx_eq(stage_ctx_ptr, stage_ctx_len, "burn")) {
        int32_t rc = control->charge(control->ctx, 1000000000ull);
        if (rc != BURNISH_PLUGIN_OK) return rc;
    }
    if (ctx_eq(stage_ctx_ptr, stage_ctx_len, "burn_ignore")) {
        /* Intentionally ignore non-zero return to verify host bridge enforces budget anyway. */
        (void)control->charge(control->ctx, 1000000000ull);
        for (size_t i = 0; i < row_count; ++i) out_scores[i] = 1.0f;
        return BURNISH_PLUGIN_OK;
    }
    if (ctx_eq(stage_ctx_ptr, stage_ctx_len, "nan")) {
        for (size_t i = 0; i < row_count; ++i) out_scores[i] = NAN;
        return BURNISH_PLUGIN_OK;
    }

    for (size_t i = 0; i < row_count; ++i) {
        int32_t rc = control->charge(control->ctx, 1);
        if (rc != BURNISH_PLUGIN_OK) return rc;

        const burnish_model_row_v1 *row = &rows[i];
        float s = st->bias + row->base_score;
        for (size_t fi = 0; fi < row->value_count; ++fi) {
            const burnish_model_value_v1 *v = &row->values[fi];
            if (v->kind == BURNISH_VALUE_U64 || v->kind == BURNISH_VALUE_I64 || v->kind == BURNISH_VALUE_F64) {
                s += (float)v->f64_val * 2.0f;
            } else if (v->kind == BURNISH_VALUE_TEXT_ARRAY && v->texts != NULL) {
                for (size_t ti = 0; ti < v->text_count; ++ti) {
                    const burnish_bytes_v1 *b = &v->texts[ti];
                    if (b->ptr != NULL && b->len >= 5) {
                        for (size_t k = 0; k + 5 <= b->len; ++k) {
                            if (memcmp(b->ptr + k, "boost", 5) == 0) {
                                s += 500.0f;
                                break;
                            }
                        }
                    }
                }
            } else if (v->kind == BURNISH_VALUE_DENSE_VECTOR && v->floats != NULL && v->float_count > 0) {
                s += v->floats[0] * 100.0f;
            }
        }
        out_scores[i] = s;
    }
    return BURNISH_PLUGIN_OK;
}

static const uint8_t k_default_ctx[] = "c-reg-v1";

static const burnish_similarity_v1 k_similarities[] = {
    {
        .struct_size = sizeof(burnish_similarity_v1),
        .requires_ttf = 1,
        .requires_collection_stats = 1,
        ._reserved = {0, 0},
        .name = "custom_sim_c",
        .version = 1,
        .create_instance = sim_create,
        .destroy_instance = sim_destroy,
        .score = sim_score,
        .explain = sim_explain,
    },
};

static const burnish_model_v1 k_models[] = {
    {
        .struct_size = sizeof(burnish_model_v1),
        ._reserved = 0,
        .name = "custom_rerank_c",
        .version = 1,
        .default_context_ptr = k_default_ctx,
        .default_context_len = sizeof(k_default_ctx) - 1,
        .create_instance = model_create,
        .destroy_instance = model_destroy,
        .score = model_score,
    },
};

static const burnish_plugin_descriptor_v1 k_descriptor = {
    .abi_version = BURNISH_PLUGIN_ABI_VERSION,
    .struct_size = sizeof(burnish_plugin_descriptor_v1),
    .plugin_name = "burnish-sample-query-plugin",
    .similarity_count = 1,
    .model_count = 1,
    .similarities = k_similarities,
    .models = k_models,
};

const burnish_plugin_descriptor_v1 *burnish_plugin_describe_v1(void) {
    return &k_descriptor;
}
