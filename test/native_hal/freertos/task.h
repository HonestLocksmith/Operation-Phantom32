#pragma once
// task.h — native-test HAL shim (ADR-004/010).
#include <freertos/FreeRTOS.h>
typedef void *TaskHandle_t;
typedef void (*TaskFunction_t)(void *);
inline int xTaskCreate(TaskFunction_t fn, const char *name, uint32_t stack, void *arg,
                       unsigned prio, TaskHandle_t *out) {
  (void)fn;
  (void)name;
  (void)stack;
  (void)arg;
  (void)prio;
  if (out)
    *out = (TaskHandle_t)1;
  return pdTRUE;
}
inline void vTaskDelete(TaskHandle_t h) {
  (void)h;
}
inline void vTaskDelay(TickType_t t) {
  (void)t;
}
