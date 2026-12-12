#pragma once
#include <Arduino.h>
#include "module.h"
#include "safety.h"
#include "hal/display_driver.h"
#include "hal/input_handler.h"
#include "hal/menu_system.h"

// display_tft: TFT/LCD display driver for boards with built-in screens
// Supports ST7789 (T-Display, Cardputer) and ILI9341 (M5Stack)
static bool dt_running = false;
static TaskHandle_t dt_task = nullptr;
static uint32_t dt_count = 0;
static uint32_t dt_errors = 0;

static void dt_run(void *) {
  dt_count = 0;
  dt_errors = 0;
  while (dt_running) {
    g_menu.tick();
    dt_count++;
    vTaskDelay(pdMS_TO_TICKS(50));
  }
  dt_task = nullptr;
  vTaskDelete(nullptr);
}

static bool dt_start(const String &q) {
  if (dt_running)
    return false;
  if (g_display.type == DISP_NONE) {
    if (!g_display.detect()) {
      dt_errors++;
      return false;
    }
  }
  if (g_display.type != DISP_TFT_240x135 && g_display.type != DISP_TFT_320x240) {
    dt_errors++;
    return false;
  }
  g_menu.init();
  dt_running = true;
  xTaskCreate(dt_run, "display_tft", 8192, nullptr, 3, &dt_task);
  return true;
}

static void dt_stop() {
  dt_running = false;
}

static void dt_routes() {
  extern WebServer server;
  server.on("/api/display tft/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = tool_start("display tft", "");
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });
  server.on("/api/display tft/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    tool_stop("display tft");
    server.send(200, "application/json", "{\"ok\":1}");
  });
  server.on("/api/display tft/status", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    server.send(200, "application/json",
                "{\"running\":" + String(dt_running ? 1 : 0) + ",\"count\":" + String(dt_count) +
                    ",\"errors\":" + String(dt_errors) + "}");
  });
}
