// smartwatch_fingerprint.cpp — Smartwatch fingerprint (ADR-009 translation unit).
#include "smartwatch_fingerprint.h"
#include "auth_manager.h"
#include <Arduino.h>
#include "module.h"
#include "safety.h"

// smartwatch_fingerprint: Smartwatch-specific fingerprinting and tracking
static bool sf_running = false;
static TaskHandle_t sf_task = nullptr;
static uint32_t sf_count = 0;
static uint32_t sf_errors = 0;

static void sf_run(void *) {
  sf_count = 0;
  sf_errors = 0;
  while (sf_running) {
    if (!safety_rate_ok(1)) {
      vTaskDelay(pdMS_TO_TICKS(50));
      continue;
    }
    sf_count++;
    vTaskDelay(pdMS_TO_TICKS(100));
  }
  sf_task = nullptr;
  vTaskDelete(nullptr);
}

bool sf_start(const String &q) {
  if (sf_running)
    return false;
  sf_running = true;
  xTaskCreate(sf_run, "smartwatch_fingerprint", 4096, nullptr, 5, &sf_task);
  return true;
}

void sf_stop() {
  sf_running = false;
}

void sf_routes() {
  extern WebServer server;
  server.on("/api/smartwatch fingerprint/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = tool_start("smartwatch fingerprint", "");
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });
  server.on("/api/smartwatch fingerprint/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    tool_stop("smartwatch fingerprint");
    server.send(200, "application/json", "{\"ok\":1}");
  });
  server.on("/api/smartwatch fingerprint/status", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    server.send(200, "application/json",
                "{\"running\":" + String(sf_running ? 1 : 0) + ",\"count\":" + String(sf_count) +
                    ",\"errors\":" + String(sf_errors) + "}");
  });
}
