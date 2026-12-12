#pragma once
#include <Arduino.h>
#include "module.h"
#include "safety.h"
#include "hal/display_driver.h"
#include "hal/input_handler.h"
#include "hal/menu_system.h"

// display_oled: SSD1306 OLED display driver (128x64 I2C)
// Renders live menu, tool status, and network stats on attached OLED
static bool do_running = false;
static TaskHandle_t do_task = nullptr;
static uint32_t do_count = 0;
static uint32_t do_errors = 0;

static void do_run(void *) {
  do_count = 0;
  do_errors = 0;
  while (do_running) {
    g_menu.tick();
    do_count++;
    vTaskDelay(pdMS_TO_TICKS(50));
  }
  do_task = nullptr;
  vTaskDelete(nullptr);
}

static bool do_start(const String &q) {
  if (do_running)
    return false;
  if (g_display.type == DISP_NONE) {
    if (!g_display.detect()) {
      do_errors++;
      return false;
    }
  }
  if (g_display.type != DISP_OLED_128x64) {
    do_errors++;
    return false;
  }
  g_menu.init();
  do_running = true;
  xTaskCreate(do_run, "display_oled", 8192, nullptr, 3, &do_task);
  return true;
}

static void do_stop() {
  do_running = false;
}

static void do_routes() {
  extern WebServer server;
  server.on("/api/display oled/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = tool_start("display oled", "");
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });
  server.on("/api/display oled/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    tool_stop("display oled");
    server.send(200, "application/json", "{\"ok\":1}");
  });
  server.on("/api/display oled/status", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    server.send(200, "application/json",
                "{\"running\":" + String(do_running ? 1 : 0) + ",\"count\":" + String(do_count) +
                    ",\"errors\":" + String(do_errors) + "}");
  });
}
