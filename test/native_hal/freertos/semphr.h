#pragma once
// semphr.h — native-test HAL shim (ADR-004/010). Mutexes are no-ops on the
// single-threaded host test runner.
#include <freertos/FreeRTOS.h>
typedef void *SemaphoreHandle_t;
inline SemaphoreHandle_t xSemaphoreCreateMutex() {
  return (SemaphoreHandle_t)1;
}
inline int xSemaphoreTake(SemaphoreHandle_t s, TickType_t t) {
  (void)s;
  (void)t;
  return pdTRUE;
}
inline int xSemaphoreGive(SemaphoreHandle_t s) {
  (void)s;
  return pdTRUE;
}
inline void vSemaphoreDelete(SemaphoreHandle_t s) {
  (void)s;
}
