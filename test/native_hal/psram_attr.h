#pragma once
// psram_attr.h — native-test HAL shim (ADR-004/010).
// PSRAM allocation is a no-op on the host; map ps_* to the standard allocator.
#include <stdlib.h>
#define P32_EXT_BSS
#ifndef ps_calloc
#define ps_calloc calloc
#endif
#ifndef ps_malloc
#define ps_malloc malloc
#endif
