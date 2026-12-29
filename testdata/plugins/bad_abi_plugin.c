#include "burnish_plugin.h"

static const burnish_plugin_descriptor_v1 k_bad_descriptor = {
    .abi_version = 999,
    .struct_size = sizeof(burnish_plugin_descriptor_v1),
    .plugin_name = "bad-abi-plugin",
    .similarity_count = 0,
    .model_count = 0,
    .similarities = NULL,
    .models = NULL,
};

const burnish_plugin_descriptor_v1 *burnish_plugin_describe_v1(void) {
    return &k_bad_descriptor;
}
