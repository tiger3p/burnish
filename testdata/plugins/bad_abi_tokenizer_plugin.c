#include "wimble_tokenizer_plugin.h"

static const wimble_tokenizer_plugin_descriptor_v1 k_bad_descriptor = {
    .abi_version = 999,
    .struct_size = sizeof(wimble_tokenizer_plugin_descriptor_v1),
    .plugin_name = "bad-abi-tokenizer-plugin",
    .tokenizer_count = 0,
    ._reserved = 0,
    .tokenizers = NULL,
};

const wimble_tokenizer_plugin_descriptor_v1 *wimble_tokenizer_plugin_describe_v1(void) {
    return &k_bad_descriptor;
}
