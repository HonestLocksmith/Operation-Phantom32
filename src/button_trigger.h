#pragma once
#include <Arduino.h>
#include "module.h"
#include "safety.h"
#include "hal/input_handler.h"

// button_trigger: Hardware button input for menu navigation and tool control
// Supports GPIO buttons (boot button, M5Stack buttons, etc.)
// Single-button mode: short press = cycle, long press = select
static bool bt1_running = false;
static TaskHandle_t bt1_task = nullptr;
static uint32_t bt1_count = 0;
static uint32_t bt1_errors = 0;

static void bt1_run(void *) {
  bt1_count = 0;
  bt1_errors = 0;
  g_input.init();
  while (bt1_running) {
    InputEvent ev = g_input.poll();
    if (ev != INPUT_NONE) {
      bt1_count++;
      g_menu.handleInput();
    }
    vTaskDelay(pdMS_TO_TICKS(20));
  }
  bt1_task = nullptr;
  vTaskDelete(nullptr);
}

static bool bt1_start(const String &q) {
  if (bt1_running)
    return false;
  if (!g_input.hasButtons()) {
    bt1_errors++;
    return false;
  }
  bt1_running = true;
  xTaskCreate(bt1_run, "button_trigger", 4096, nullptr, 4, &bt1_task);
  return true;
}

static void bt1_stop() {
  bt1_running = false;
}

static void bt1_routes() {
  extern WebServer server;
  server.on("/api/button trigger/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = tool_start("button trigger", "");
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });
  server.on("/api/button trigger/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    tool_stop("button trigger");
    server.send(200, "application/json", "{\"ok\":1}");
  });
  server.on("/api/button trigger/status", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    server.send(200, "application/json",
                "{\"running\":" + String(bt1_running ? 1 : 0) + ",\"count\":" + String(bt1_count) +
                    ",\"errors\":" + String(bt1_errors) + "}");
  });
}
