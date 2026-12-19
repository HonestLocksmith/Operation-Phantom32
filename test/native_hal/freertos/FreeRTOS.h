#pragma once
// FreeRTOS.h — native-test HAL shim (ADR-004/010). Scheduler primitives are
// no-ops on the host; module logic under test does not depend on real tasking.
#include <stdint.h>
typedef uint32_t TickType_t;
#ifndef pdTRUE
#define pdTRUE 1
#define pdFALSE 0
#endif
#ifndef pdPASS
#define pdPASS pdTRUE
#define pdFAIL pdFALSE
#endif
#ifndef portMAX_DELAY
#define portMAX_DELAY ((TickType_t)0xffffffffUL)
#endif
#ifndef pdMS_TO_TICKS
#define pdMS_TO_TICKS(ms) ((TickType_t)(ms))
#endif
