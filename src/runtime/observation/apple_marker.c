#define OS_LOG_STRING_SECTION "__TEXT,__oslogstring,regular"
#include <os/signpost.h>
#include <pthread.h>
#include <stdint.h>
#include <dlfcn.h>
static void *marker_image;
// The SDK expects an image header. Resolve this object's actual image rather
// than the toolchain's C++ destructor registration handle.
#define __dso_handle (*(struct mach_header *)marker_image)
static os_log_t marker_log;
static pthread_once_t marker_once = PTHREAD_ONCE_INIT;
static void create_marker_log(void) {
    Dl_info image;
    if (!dladdr((const void *)&create_marker_log, &image)) return;
    marker_image = image.dli_fbase;
    marker_log = os_log_create("burnish.observation", "PointsOfInterest");
}
void burnish_observation_marker_init(void) {
    pthread_once(&marker_once, create_marker_log);
}
int burnish_observation_marker(uint64_t ordinal) {
    if (!marker_image || !os_signpost_enabled(marker_log)) return 0;
    os_signpost_event_emit(marker_log, OS_SIGNPOST_ID_EXCLUSIVE, "diagnostic-clock", "marker=%{public}llu", (unsigned long long)ordinal);
    return 1;
}
