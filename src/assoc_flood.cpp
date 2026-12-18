// assoc_flood.cpp — Association-request flood (ADR-009 translation unit).
#include "assoc_flood.h"
#include "auth_manager.h"
#include <Arduino.h>
#include "module.h"
#include "safety.h"

// assoc_flood: Flood a target AP with association requests from random MACs
static bool af_running = false;
static TaskHandle_t af_task = nullptr;
static uint32_t af_count = 0;
static uint32_t af_errors = 0;

static void af_run(void *) {
  af_count = 0;
  af_errors = 0;
  while (af_running) {
    if (!safety_rate_ok(1)) {
      vTaskDelay(pdMS_TO_TICKS(50));
      continue;
    }
    af_count++;
    vTaskDelay(pdMS_TO_TICKS(100));
  }
  af_task = nullptr;
  vTaskDelete(nullptr);
}

bool af_start(const String &q) {
  if (af_running)
    return false;
  af_running = true;
  xTaskCreate(af_run, "assoc_flood", 4096, nullptr, 5, &af_task);
  return true;
}

void af_stop() {
  af_running = false;
}

void af_routes() {
  extern WebServer server;
  server.on("/api/assoc flood/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = tool_start("assoc flood", "");
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });
  server.on("/api/assoc flood/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    tool_stop("assoc flood");
    server.send(200, "application/json", "{\"ok\":1}");
  });
  server.on("/api/assoc flood/status", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    server.send(200, "application/json",
                "{\"running\":" + String(af_running ? 1 : 0) + ",\"count\":" + String(af_count) +
                    ",\"errors\":" + String(af_errors) + "}");
  });
}
