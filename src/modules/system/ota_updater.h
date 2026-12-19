#pragma once
#include <Arduino.h>
#include <HTTPClient.h>
#include <Update.h>
#include <WiFi.h>

#include "module.h"
#include "safety.h"

// ota_updater: Signed OTA firmware updates over WiFi.
// Downloads a .ph32 signed image, verifies Ed25519 signature via
// BrowserFlasher, then flashes only if valid.
// Enforces HTTPS-only, no redirects, size-bounded download.
// Prefix: "ota_"

static bool ota_running = false;
static TaskHandle_t ota_task = nullptr;
static uint32_t ota_errors = 0;
static uint8_t ota_progress = 0;
static char ota_status[64] = "idle";
static char ota_url[256] = "";

static void ota_set_status(const char *s) {
  strncpy(ota_status, s, 63);
  ota_status[63] = '\0';
}

static constexpr uint32_t OTA_MAX_IMAGE_SIZE = FV_HEADER_SIZE + FV_MAX_PAYLOAD;
// Payload is streamed to flash in small chunks; the whole image is never held
// in RAM, so this is the entire download buffer regardless of firmware size.
static constexpr uint32_t OTA_CHUNK = 4096;
// Abort if the server goes quiet mid-transfer for this long, so a dropped
// connection can never wedge the update task indefinitely.
static constexpr uint32_t OTA_STALL_MS = 20000;

static void ota_cleanup_task() {
  ota_running = false;
  ota_task = nullptr;
  vTaskDelete(nullptr);
}

// Download, authenticate, and flash a signed image entirely in a streaming
// fashion. The header (which carries the Ed25519 signature and the payload's
// SHA-256) is read and authenticated first; the payload is then written to the
// inactive OTA partition in small chunks while a running hash is computed, and
// the boot partition is switched only if that hash matches the signed digest.
// Peak RAM is one OTA_CHUNK buffer, so this works on boards with no PSRAM.
static void ota_run(void *) {
  ota_progress = 0;
  ota_set_status("connecting");

  if (WiFi.status() != WL_CONNECTED) {
    ota_set_status("error: no WiFi");
    ota_errors++;
    ota_cleanup_task();
    return;
  }

  if (!g_browser_flasher || !g_firmware_verifier || !g_firmware_verifier->hasKey()) {
    ota_set_status("error: no signing key");
    ota_errors++;
    ota_cleanup_task();
    return;
  }

  ota_set_status("downloading");

  HTTPClient http;
  http.begin(ota_url);
  http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
  http.setConnectTimeout(15000);
  http.setTimeout(30000);
  int code = http.GET();

  if (code != HTTP_CODE_OK) {
    char buf[64];
    snprintf(buf, sizeof(buf), "error: HTTP %d", code);
    ota_set_status(buf);
    ota_errors++;
    http.end();
    ota_cleanup_task();
    return;
  }

  int total = http.getSize();
  if (total <= (int)FV_HEADER_SIZE || (uint32_t)total > OTA_MAX_IMAGE_SIZE) {
    ota_set_status("error: bad size");
    ota_errors++;
    http.end();
    ota_cleanup_task();
    return;
  }

  WiFiClient *stream = http.getStreamPtr();

  // --- Phase 1: read the fixed-size header, then authenticate it before any
  // byte is written to flash. A forged header fails here and nothing is
  // flashed. ---
  uint8_t header[FV_HEADER_SIZE];
  uint32_t hgot = 0;
  uint32_t lastData = millis();
  while (ota_running && hgot < FV_HEADER_SIZE) {
    int avail = stream->available();
    if (avail <= 0) {
      if (!http.connected() && stream->available() <= 0)
        break;
      if (millis() - lastData > OTA_STALL_MS)
        break;
      vTaskDelay(pdMS_TO_TICKS(10));
      continue;
    }
    int rd = stream->readBytes(header + hgot, min((int)(FV_HEADER_SIZE - hgot), avail));
    if (rd <= 0)
      break;
    hgot += rd;
    lastData = millis();
  }

  if (!ota_running) {
    http.end();
    ota_set_status("cancelled");
    ota_cleanup_task();
    return;
  }
  if (hgot != FV_HEADER_SIZE) {
    http.end();
    ota_set_status("error: short header");
    ota_errors++;
    ota_cleanup_task();
    return;
  }

  ota_set_status("verifying signature");
  ota_progress = 5;

  if (!g_browser_flasher->stageHeader(header, FV_HEADER_SIZE)) {
    http.end();
    const char *err = "error: signature rejected";
    FlashError fe = g_browser_flasher->progress().error;
    if (fe == FlashError::INVALID_MAGIC)
      err = "error: not a .ph32 image";
    else if (fe == FlashError::TOO_LARGE)
      err = "error: image too large";
    ota_set_status(err);
    ota_errors++;
    ota_cleanup_task();
    return;
  }

  uint32_t payloadSize = g_browser_flasher->firmware().size;
  if ((uint32_t)total != FV_HEADER_SIZE + payloadSize) {
    http.end();
    ota_set_status("error: size mismatch");
    ota_errors++;
    ota_cleanup_task();
    return;
  }

  if (!g_browser_flasher->beginFlash()) {
    http.end();
    ota_set_status("error: flash begin failed");
    ota_errors++;
    ota_cleanup_task();
    return;
  }

  // --- Phase 2: stream the payload straight to the inactive partition. Only
  // one small chunk is ever in RAM. ---
  uint8_t *chunk = (uint8_t *)malloc(OTA_CHUNK);
  if (!chunk) {
    g_browser_flasher->abort();
    http.end();
    ota_set_status("error: out of memory");
    ota_errors++;
    ota_cleanup_task();
    return;
  }

  ota_set_status("flashing");
  uint32_t written = 0;
  lastData = millis();
  bool stalled = false;
  while (ota_running && written < payloadSize) {
    int avail = stream->available();
    if (avail <= 0) {
      if (!http.connected() && stream->available() <= 0)
        break;
      if (millis() - lastData > OTA_STALL_MS) {
        stalled = true;
        break;
      }
      vTaskDelay(pdMS_TO_TICKS(10));
      continue;
    }
    uint32_t want = min(OTA_CHUNK, payloadSize - written);
    int rd = stream->readBytes(chunk, min((int)want, avail));
    if (rd <= 0)
      break;
    if (!g_browser_flasher->writeChunk(chunk, (uint32_t)rd)) {
      free(chunk);
      g_browser_flasher->abort();
      http.end();
      ota_set_status("error: write failed");
      ota_errors++;
      ota_cleanup_task();
      return;
    }
    written += rd;
    lastData = millis();
    ota_progress = 5 + (uint8_t)((written * 90UL) / payloadSize);
  }
  free(chunk);
  http.end();

  if (!ota_running) {
    g_browser_flasher->abort();
    ota_set_status("cancelled");
    ota_cleanup_task();
    return;
  }
  if (written != payloadSize) {
    g_browser_flasher->abort();
    ota_set_status(stalled ? "error: download stalled" : "error: incomplete download");
    ota_errors++;
    ota_cleanup_task();
    return;
  }

  ota_set_status("verifying image");
  ota_progress = 97;

  // finalize() recomputes the hash of everything written and refuses to switch
  // the boot partition unless it matches the signed digest, so a payload that
  // was tampered in transit is rejected here and the running firmware is left
  // untouched.
  if (!g_browser_flasher->finalize()) {
    ota_set_status("error: image verification failed");
    ota_errors++;
    ota_cleanup_task();
    return;
  }

  ota_set_status("success — rebooting");
  ota_progress = 100;
  vTaskDelay(pdMS_TO_TICKS(1500));
  ESP.restart();

  ota_cleanup_task();
}

static bool ota_start(const String &url) {
  if (ota_running)
    return false;
  if (url.length() > 0) {
    if (!url.startsWith("https://")) {
      return false;
    }
    strncpy(ota_url, url.c_str(), 255);
    ota_url[255] = '\0';
  }
  if (strlen(ota_url) == 0)
    return false;
  if (strncmp(ota_url, "https://", 8) != 0)
    return false;
  ota_running = true;
  ota_progress = 0;
  ota_errors = 0;
  ota_set_status("starting");
  // Larger stack than a typical tool task: the TLS download path pulls in
  // mbedtls, which is stack-hungry. If the task can't be created, clear the
  // running flag so a later attempt isn't permanently blocked.
  BaseType_t created = xTaskCreate(ota_run, "ota_updater", 16384, nullptr, 5, &ota_task);
  if (created != pdPASS) {
    ota_running = false;
    ota_task = nullptr;
    ota_set_status("error: task create failed");
    return false;
  }
  return true;
}

static void ota_stop() {
  ota_running = false;
}

static void ota_routes() {
  extern WebServer server;
  server.on("/api/ota/start", HTTP_POST, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    if (!am_check_csrf()) {
      server.send(403, "application/json", "{\"error\":\"Invalid or missing CSRF token\"}");
      return;
    }
    if (!g_browser_flasher) {
      server.send(503, "application/json",
                  "{\"error\":\"No signing key loaded — OTA unavailable\"}");
      return;
    }
    String url = "";
    if (server.hasArg("plain")) {
      url = server.arg("plain");
    } else if (server.hasArg("url")) {
      url = server.arg("url");
    }
    if (url.length() == 0 || !url.startsWith("https://")) {
      server.send(400, "application/json", "{\"error\":\"HTTPS URL required\"}");
      return;
    }
    if (!ota_start(url)) {
      server.send(409, "application/json", "{\"error\":\"OTA already running or invalid URL\"}");
      return;
    }
    server.send(200, "application/json", "{\"ok\":1,\"status\":\"started\"}");
  });
  server.on("/api/ota/stop", HTTP_POST, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    if (!am_check_csrf()) {
      server.send(403, "application/json", "{\"error\":\"Invalid or missing CSRF token\"}");
      return;
    }
    ota_stop();
    server.send(200, "application/json", "{\"ok\":1}");
  });
  server.on("/api/ota/status", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    server.send(200, "application/json",
                "{\"running\":" + String(ota_running ? 1 : 0) + ",\"progress\":" +
                    String(ota_progress) + ",\"status\":\"" + String(ota_status) +
                    "\""
                    ",\"errors\":" +
                    String(ota_errors) + "}");
  });
}
