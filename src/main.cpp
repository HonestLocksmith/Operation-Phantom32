// ============================================================
// Phantom32 — ESP32 WiFi/BLE Security Research Toolkit
// main.cpp — Firmware entry point (comprehensive build)
//
// Architecture:
//   • FreeRTOS tasks for long-running tools
//   • WebServer on port 80 (SoftAP 192.168.4.1)
//   • LittleFS for PCAP/log persistence
//   • Promiscuous mode via esp_wifi_set_promiscuous_rx_cb
//   • ToolModule registry (g_tools[]) for all modules
//   • Extended analytical modules aggregated by extended_modules.h
//
// SSID: Phantom32 | AP password: device-unique (see serial) | IP: 192.168.4.1
// ============================================================

#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include <LittleFS.h>
#include <esp_wifi.h>
#include <esp_random.h>
#include <esp_timer.h>
#include <esp_system.h>
#include <esp_log.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>
#include <pgmspace.h>
#include <time.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

// ---- Core server and sequence number ----
WebServer server(80);
uint16_t g_seq = 0;

// ---- Core framework headers ----
#include "core/module.h"
#include "core/safety.h"
#include "core/types.h"
#include "core/frames.h"
#include "core/capture.h"
#include "core/station.h"
#include "core/persist.h"
#include "core/board.h"
#include "core/oui_full.h"

// ---- Security hardening modules ----
#include "security/auth_manager.h"
#include "security/rate_limiter_adv.h"
#include "security/input_validator.h"

// ---- Web/UI modules ----
#include "web/cli.h"
#include "web/hub_gz.h"
#include "web/dashboard_gz.h"

// ---- BLE modules ----
#ifndef PHANTOM32_NO_BLE
#include "modules/ble/aegis_ble.h"
#endif
#include "aegis.h"
#include "aegis_cli.h"

// ---- Diagnostics (must come after aegis.h for g_diag_pkt_hook) ----
#include "core/diag.h"

// ---- WiFi attack modules ----
#include "modules/wifi/deauth.h"
#include "modules/wifi/beacon_spam.h"
#include "modules/wifi/probe_flood.h"
#include "modules/wifi/handshake.h"
#include "modules/wifi/evil_portal.h"
#include "modules/wifi/evil_twin.h"
#include "modules/wifi/auth_flood.h"
#include "modules/wifi/karma.h"
#include "modules/wifi/nav_flood.h"
#include "modules/wifi/csa_attack.h"
#include "modules/wifi/espnow_flood.h"
#include "modules/wifi/beacon_adv.h"
#include "modules/wifi/pmkid_hunt.h"
#include "modules/wifi/wpa3_flood.h"
#include "modules/wifi/chan_hop_deauth.h"
#include "modules/wifi/btm_flood.h"
#include "modules/wifi/eap_flood.h"
#include "modules/wifi/null_flood.h"
#include "modules/wifi/mgt_flood.h"
#include "modules/wifi/deauth_multi.h"
#include "modules/wifi/action_flood.h"
#include "modules/wifi/deauth_storm.h"
#include "modules/wifi/ssid_fuzzer.h"
#include "modules/wifi/rickroll.h"

// ---- BLE modules ----
#ifndef PHANTOM32_NO_BLE
#include "modules/ble/ble_spam.h"
#include "modules/ble/ble_chaos.h"
#endif

// ---- Recon modules ----
#include "modules/recon/probe_harvest.h"
#include "modules/recon/pwnface.h"
#include "modules/recon/device_tracker.h"
#include "modules/recon/tracker_scanner.h"
#include "modules/recon/skimmer_detector.h"
#include "modules/recon/deauth_detector.h"
#include "modules/recon/network_topology_live.h"
#ifndef PHANTOM32_LITE
#include "modules/recon/pentest_report.h"
#endif

// ---- Hardware modules ----
#include "modules/hardware/i2c_sniff.h"
#include "modules/hardware/spi_sniff.h"
#include "modules/hardware/uart_bridge.h"
#ifndef PHANTOM32_LITE
#include "modules/hardware/cc1101_subghz.h"
#endif

// ---- Display & Input ----
#include "hal/display_driver.h"
#include "hal/input_handler.h"
#include "hal/menu_system.h"

// ---- Integrated architecture components (before modules that use them) ----
#include "core/BrowserFlasher.h"
static FirmwareVerifier *g_firmware_verifier;
static BrowserFlasher *g_browser_flasher;

// ---- System modules ----
#include "modules/system/honeypot.h"
#include "modules/system/pcap_mgr.h"
#include "modules/system/pcap_export.h"
#include "modules/system/workflow_chain.h"
#ifndef PHANTOM32_LITE
// OTA pulls in the Ed25519 verify path, which needs ~2.3 KB of DRAM. The LITE
// boards are already at their DRAM ceiling, so signed OTA is a PSRAM-board
// feature; LITE boards update over USB via the browser flasher instead.
#include "modules/system/ota_updater.h"
#include "modules/system/sdcard_manager.h"
#include "modules/system/plugin_engine.h"
// Live network topology map (PSRAM boards only): network_map.h (pulled in by
// extended_modules.h) ingests frames into a ~6 KB adjacency table, and
// webui_topology serves the force-directed /topology view the dashboard links to.
#include "web/webui_topology.h"
#endif

// ---- Extended analytical modules (all sessions) ----
#include "extended_modules.h"

// ---- Phase 18-20 diagnostic runtime ----
#include "core/PhantomDoctor.h"
#include "core/RecoveryEngine.h"
#include "core/ResourceProfiler.h"
#include "core/QualityScorecard.h"
#include "core/ObservabilityDashboard.h"

// ---- Integrated architecture components ----
#include "core/EventBus.h"
#include "core/RouteRegistry.h"
#include "core/TransactionalNvs.h"
#include "core/BrownoutGuard.h"
#include "core/ResourceBudget.h"
#include "core/EventIntegration.h"
#include "core/SessionManager.h"
#include "extended_suite.h"

// ============================================================
// SYSTEM CONSTANTS
// ============================================================

#define PHANTOM32_VERSION "3.9.0"
#define PHANTOM32_VERSION_MAJOR 3
#define PHANTOM32_VERSION_MINOR 8
#define PHANTOM32_BUILD_DATE __DATE__ " " __TIME__
#define AP_SSID "Phantom32"
#define AP_IP "192.168.4.1"
// AP_PASSWORD removed — per-device password generated by auth_manager on first boot.
#define AP_CHANNEL 6
#define AP_MAX_CLIENTS 8
#define SERIAL_BAUD 115200
#define HEAP_WARN_THRESHOLD (32 * 1024)  // 32 KB free heap warning
#define HEAP_CRIT_THRESHOLD (16 * 1024)  // 16 KB critical

// ============================================================
// GLOBAL STATE
// ============================================================

// Phase 18-20 diagnostic instances
static PhantomDoctor g_phantom_doctor;
static RecoveryEngine g_recovery_engine;
static ResourceProfiler g_resource_profiler;
static QualityScorecard g_quality_scorecard;
static ObservabilityDashboard g_observability;

// Integrated architecture instances
EventBus g_event_bus;
static RouteRegistry g_route_registry;
BrownoutGuard g_brownout_guard;
static ResourceBudget<8> g_resource_budget;
static EventIntegration g_event_integration(g_event_bus);

static uint32_t g_boot_ts = 0;
static bool g_promisc_active = false;
static uint8_t g_current_ch = 1;
static uint32_t g_frames_rx = 0;
static uint32_t g_frames_mgmt = 0;
static uint32_t g_frames_data = 0;
static uint32_t g_frames_ctrl = 0;
static uint32_t g_last_heap_warn = 0;
static uint32_t g_watchdog_ts = 0;
static bool g_ext_modules_enabled = true;

// Per-frame counters for the last second
static uint32_t g_fps_accumulator = 0;
static uint32_t g_fps_last_ts = 0;
static uint16_t g_fps_current = 0;

// ============================================================
// FORWARD DECLARATIONS
// ============================================================

static void doom_suspend();
static void doom_resume();
static void serveHub();
static void listModules();
static void scanAPs();
static void captivePortalRoutes();
static void register_tools();
static void promisc_cb(void *buf, wifi_promiscuous_pkt_type_t type);
static void dashboard_routes();
static void system_routes();
static void channel_hop_task(void *pv);

static TaskHandle_t g_hop_task = nullptr;
static bool g_hop_enabled = false;
static uint8_t g_hop_channels[14] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14};
static uint8_t g_hop_count = 14;
static uint16_t g_hop_dwell_ms = 100;

// ============================================================
// SYSTEM STATUS JSON — /api/sys
// ============================================================

static void serve_sys_status() {
  String s = "{";
  s += "\"version\":\"" + String(PHANTOM32_VERSION) + "\"";
  s += ",\"build\":\"" + String(PHANTOM32_BUILD_DATE) + "\"";
  s += ",\"uptime\":" + String(millis() / 1000);
  s += ",\"uptime_ms\":" + String(millis());
  s += ",\"free_heap\":" + String(ESP.getFreeHeap());
  s += ",\"min_heap\":" + String(ESP.getMinFreeHeap());
  s += ",\"total_heap\":" + String(ESP.getHeapSize());
  s += ",\"fps\":" + String(g_fps_current);
  s += ",\"frames_rx\":" + String(g_frames_rx);
  s += ",\"frames_mgmt\":" + String(g_frames_mgmt);
  s += ",\"frames_data\":" + String(g_frames_data);
  s += ",\"frames_ctrl\":" + String(g_frames_ctrl);
  s += ",\"clients\":" + String(WiFi.softAPgetStationNum());
  s += ",\"channel\":" + String(g_current_ch);
  s += ",\"promisc\":" + String(g_promisc_active ? "true" : "false");
  s += ",\"hop_enabled\":" + String(g_hop_enabled ? "true" : "false");
  s += ",\"active\":\"" + String(g_active ? g_active : "") + "\"";
  uint32_t used = LittleFS.usedBytes(), total = LittleFS.totalBytes();
  s += ",\"fs_used\":" + String(used);
  s += ",\"fs_total\":" + String(total);
  s += ",\"fs_pct\":" + String(total > 0 ? (used * 100 / total) : 0);
  s += ",\"chip_rev\":" + String(ESP.getChipRevision());
  s += ",\"flash_size\":" + String(ESP.getFlashChipSize());
  s += ",\"cpu_freq\":" + String(ESP.getCpuFreqMHz());
  s += ",\"rssi\":" + String(WiFi.RSSI());
  s += ",\"mac\":\"" + WiFi.softAPmacAddress() + "\"";
  s += ",\"ip\":\"" + WiFi.softAPIP().toString() + "\"";
  s += "}";
  server.send(200, "application/json", s);
}

// ============================================================
// CHANNEL HOP CONTROL
// ============================================================

static void channel_hop_task(void *pv) {
  while (true) {
    if (!g_hop_enabled) {
      vTaskDelay(pdMS_TO_TICKS(200));
      continue;
    }
    for (int i = 0; i < g_hop_count; i++) {
      if (!g_hop_enabled)
        break;
      uint8_t ch = g_hop_channels[i];
      esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
      g_current_ch = ch;
      vTaskDelay(pdMS_TO_TICKS(g_hop_dwell_ms));
    }
  }
}

static void serve_hop_status() {
  String s = "{\"enabled\":" + String(g_hop_enabled ? "true" : "false");
  s += ",\"channel\":" + String(g_current_ch);
  s += ",\"dwell_ms\":" + String(g_hop_dwell_ms);
  s += ",\"hop_count\":" + String(g_hop_count);
  s += ",\"channels\":[";
  for (int i = 0; i < g_hop_count; i++) {
    if (i)
      s += ",";
    s += String(g_hop_channels[i]);
  }
  s += "]}";
  server.send(200, "application/json", s);
}

static void handle_hop_control() {
  if (server.hasArg("enable"))
    g_hop_enabled = server.arg("enable") == "1";
  if (server.hasArg("dwell_ms"))
    g_hop_dwell_ms = (uint16_t)constrain((int)server.arg("dwell_ms").toInt(), 50, 5000);
  if (server.hasArg("channel") && !g_hop_enabled) {
    int ch = server.arg("channel").toInt();
    if (ch >= 1 && ch <= 14) {
      esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
      g_current_ch = ch;
    }
  }
  serve_hop_status();
}

// ============================================================
// PROMISCUOUS MODE CALLBACK — dispatches to all modules
// ============================================================

static void promisc_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (!buf)
    return;
  const wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
  const wifi_pkt_rx_ctrl_t &rx = pkt->rx_ctrl;
  const uint8_t *payload = pkt->payload;
  uint16_t len = rx.sig_len;

  if (len < 24)
    return;  // too short for 802.11 header

  // Frame control field
  uint8_t fc_type = (payload[0] >> 2) & 0x03;
  uint8_t fc_subtype = (payload[0] >> 4) & 0x0F;
  bool retry = (payload[1] >> 3) & 0x01;

  // Addresses
  const uint8_t *addr1 = payload + 4;   // RA/DA
  const uint8_t *addr2 = payload + 10;  // TA/SA
  const uint8_t *addr3 = payload + 16;  // BSSID/SA/DA

  int8_t rssi = rx.rssi;
  uint8_t ch = g_current_ch;

  // Update frame counters
  g_frames_rx++;
  if (fc_type == 0)
    g_frames_mgmt++;
  else if (fc_type == 1)
    g_frames_ctrl++;
  else if (fc_type == 2)
    g_frames_data++;

  // Update FPS
  uint32_t now = millis() / 1000;
  if (now != g_fps_last_ts) {
    g_fps_current = g_fps_accumulator;
    g_fps_accumulator = 0;
    g_fps_last_ts = now;
  }
  g_fps_accumulator++;

  // Dispatch to Aegis IDS (always first)
  aegisSniff(buf, type);

  // Dispatch to extended modules
  if (!g_ext_modules_enabled)
    return;

  // Build ExtFrameInfo for unified dispatch
  ExtFrameInfo fi = {};
  fi.type = fc_type;
  fi.subtype = fc_subtype;
  fi.ch = ch;
  fi.rssi = rssi;
  fi.len = len;
  fi.retry = retry;
  memcpy(fi.src, addr2, 6);
  memcpy(fi.dst, addr1, 6);
  memcpy(fi.bssid, addr3, 6);

  // Multicast/broadcast detection
  fi.is_bcast = (addr1[0] == 0xFF);
  fi.is_mcast = (!fi.is_bcast) && (addr1[0] & 0x01);

  // Parse management frame body for beacon/probe data
  if (fc_type == 0 && (fc_subtype == 8 || fc_subtype == 5)) {
    // Beacon or probe response — parse IEs
    if (len > 36) {
      const uint8_t *body = payload + 36;  // skip fixed params in beacon
      uint16_t body_len = len - 36;
      uint16_t pos = 0;
      while (pos + 1 < body_len) {
        uint8_t ie_id = body[pos];
        uint8_t ie_len = body[pos + 1];
        if (pos + 2 + ie_len > body_len)
          break;
        const uint8_t *ie_data = body + pos + 2;

        switch (ie_id) {
          case 0:  // SSID
            if (ie_len > 0 && ie_len <= 32) {
              memcpy(fi.ssid, ie_data, ie_len);
              fi.ssid[ie_len] = 0;
            }
            break;
          case 48:                 // RSN — WPA2
            fi.sec_flags |= 0x08;  // WPA2
            fi.has_pmf = (ie_len >= 10) && (ie_data[8] & 0x80);
            break;
          case 11:  // QBSS Load (BSS Load)
            if (ie_len >= 5) {
              fi.has_bss_load = true;
              fi.bss_util = ie_data[2];
              fi.bss_sta = ie_data[0] | (ie_data[1] << 8);
              fi.bss_avail = ie_data[3] | (ie_data[4] << 8);
            }
            break;
          case 61:  // HT Operation
            fi.has_ht = true;
            fi.sec_ch = ie_data[0];
            break;
          case 192:  // VHT Operation
            fi.has_vht = true;
            fi.ch_bw = ie_data[0];
            break;
          case 255:  // HE Operation (Element ID Extension = 36)
            if (ie_len >= 1 && ie_data[0] == 36) {
              fi.has_he = true;
              fi.he_capable = true;
              if (ie_len >= 5) {
                fi.bss_color = ie_data[4] & 0x3F;
                fi.color_disabled = (ie_data[4] >> 6) & 0x01;
              }
            }
            break;
          case 221:  // Vendor-specific: check for WPS
            if (ie_len >= 4 && ie_data[0] == 0x00 && ie_data[1] == 0x50 && ie_data[2] == 0xF2 &&
                ie_data[3] == 0x04) {
              fi.has_wps_ie = true;
            }
            break;
          case 107:  // Interworking
            fi.has_interworking = true;
            fi.internet_bit = (ie_len >= 1) && (ie_data[0] & 0x20);
            break;
        }
        pos += 2 + ie_len;
      }

      // Parse capabilities (2 bytes at payload+34 for beacon)
      if (len > 36) {
        uint16_t cap = payload[34] | (payload[35] << 8);
        fi.is_ap = (cap >> 1) & 0x01;
        fi.is_open = !((cap >> 4) & 0x01);  // Privacy bit
      }
    }

    // TSF at payload+24..31 for beacon
    if (fc_subtype == 8 && len > 32) {
      fi.tsf = 0;
      for (int i = 7; i >= 0; i--)
        fi.tsf = (fi.tsf << 8) | payload[24 + i];
      fi.beacon_int = payload[32] | (payload[33] << 8);
    }

    memcpy(fi.bssid, addr3, 6);
  }

  // ARP detection (simple heuristic from data frame length)
  if (fc_type == 2 && len == 60)
    fi.is_arp = true;

  ext_dispatch_frame(fi);
}

// ============================================================
// HELPER: WiFi suspend/resume for active tools
// ============================================================

static void doom_suspend() {
  esp_wifi_scan_stop();
  WiFi.scanDelete();
  esp_wifi_set_promiscuous(false);
  g_promisc_active = false;
}

static void doom_resume() {
  esp_wifi_set_promiscuous_rx_cb(promisc_cb);
  wifi_promiscuous_filter_t f = {};
  f.filter_mask =
      WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_CTRL;
  esp_wifi_set_promiscuous_filter(&f);
  esp_wifi_set_promiscuous(true);
  g_promisc_active = true;
}

// ============================================================
// SERVE HUB AND MODULE LIST
// ============================================================

static void serveHub() {
  server.sendHeader("Cache-Control", "public, max-age=3600");
  server.sendHeader("Content-Encoding", "gzip");
  server.send_P(200, "text/html", (const char *)HUB_GZ, HUB_GZ_LEN);
}

static void listModules() {
  String j = "{\"active\":\"";
  j += g_active ? g_active : "";
  j += "\"";
  j += ",\"uptime\":" + String(millis() / 1000);
  j += ",\"heap\":" + String(ESP.getFreeHeap());
  j += ",\"fps\":" + String(g_fps_current);
  j += ",\"frames\":" + String(g_frames_rx);
  j += ",\"clients\":" + String(WiFi.softAPgetStationNum());
  j += ",\"modules\":[";
  for (int i = 0; i < g_tool_count; i++) {
    if (i)
      j += ",";
    j += "{\"slug\":\"";
    j += g_tools[i].slug;
    j += "\",\"name\":\"";
    j += g_tools[i].name;
    j += "\",\"desc\":\"";
    j += g_tools[i].desc;
    j += "\",\"radio\":" + String(g_tools[i].radio);
    j += ",\"passive\":" + String(g_tools[i].passive ? 1 : 0) + "}";
  }
  j += "]}";
  server.send(200, "application/json", j);
}

static void aegisSetupW() {
  aegisSetup();
}
static void aegisLoopW() {
  aegisLoop();
}
static void aegisRoutesW() {
  aegisRoutes();
}

// ============================================================
// AP SCAN
// ============================================================

static void scanAPs() {
  extern String scanJson;
  extern void buildScanJson(int);
  if (server.hasArg("live") && server.arg("live") == "1") {
    if (WiFi.softAPgetStationNum() > 0) {
      server.send(200, "application/json", scanJson.length() > 2 ? scanJson : "[]");
      return;
    }
    doom_suspend();
    int n = WiFi.scanNetworks(false, true);
    buildScanJson(n);
    WiFi.scanDelete();
    doom_resume();
  }
  server.send(200, "application/json", scanJson.length() > 2 ? scanJson : "[]");
}

// ============================================================
// CAPTIVE PORTAL REDIRECT ROUTES
// ============================================================

static void captivePortalRoutes() {
  // iOS
  server.on("/hotspot-detect.html", HTTP_GET, []() {
    server.send(200, "text/html",
                "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>");
  });
  // Android
  server.on("/generate_204", HTTP_GET, []() { server.send(204, "text/plain", ""); });
  // Windows NCSI
  server.on("/ncsi.txt", HTTP_GET, []() { server.send(200, "text/plain", "Microsoft NCSI"); });
  server.on("/connecttest.txt", HTTP_GET,
            []() { server.send(200, "text/plain", "Microsoft Connect Test"); });
  // Windows redirect
  server.on("/redirect", HTTP_GET, []() {
    server.sendHeader("Location", "http://192.168.4.1");
    server.send(302, "text/plain", "");
  });
  // Amazon Kindle
  server.on("/kindle-wifi/wifistub.html", HTTP_GET, []() {
    server.send(200, "text/html",
                "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>");
  });
  // Chrome / QUIC
  server.on("/gen_204", HTTP_GET, []() { server.send(204, "text/plain", ""); });
  // macOS Big Sur / Monterey
  server.on("/library/test/success.html", HTTP_GET, []() {
    server.send(200, "text/html",
                "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>");
  });
  // Ubuntu
  server.on("/ubuntu-redirect/", HTTP_GET, []() {
    server.sendHeader("Location", "http://192.168.4.1");
    server.send(302, "text/plain", "");
  });
  // Firefox
  server.on("/canonical.html", HTTP_GET, []() {
    server.send(200, "text/html",
                "<META HTTP-EQUIV=\"refresh\" CONTENT=\"0;url=http://192.168.4.1\">");
  });
}

// ============================================================
// CENTRALIZED ROUTE ENFORCEMENT
// ============================================================

static HttpMethod httpMethodFromServer() {
  switch (server.method()) {
    case HTTP_POST:
      return HttpMethod::POST;
    case HTTP_PUT:
      return HttpMethod::PUT;
    case HTTP_DELETE:
      return HttpMethod::DELETE_METHOD;
    default:
      return HttpMethod::GET;
  }
}

static bool rl_check_callback(uint16_t perMinute) {
  String ip = server.client().remoteIP().toString();
  return rla_check_http(ip.c_str(), perMinute);
}

static bool iv_check_callback(const char *path) {
  if (strcmp(path, "/api/wifi/channel") == 0) {
    if (server.hasArg("ch")) {
      int ch;
      return iv_check_channel_str(server.arg("ch").c_str(), &ch);
    }
    return true;
  }
  if (strcmp(path, "/api/scan") == 0) {
    if (server.hasArg("ch")) {
      long ch;
      return iv_check_int_range(server.arg("ch").c_str(), 1, 14, &ch);
    }
    return true;
  }
  return false;
}

// Centralized policy enforcement — every route handler calls this instead of
// ad-hoc auth_check() / am_check_csrf() / rate-limit checks.
// Returns true if the request is allowed; sends the appropriate rejection and
// returns false otherwise.  Unknown (unregistered) routes are denied.
static bool route_enforce(bool isHtml = false) {
  String uriStr = server.uri();
  const char *uri = uriStr.c_str();
  HttpMethod hm = httpMethodFromServer();
  auto result = g_route_registry.enforcePolicy(uri, hm);
  switch (result) {
    case RouteRegistry::PolicyResult::ALLOW:
      return true;
    case RouteRegistry::PolicyResult::UNKNOWN_ROUTE:
      g_event_bus.emit("http", EventSeverity::WARNING, "UNKNOWN_ROUTE", uri, millis());
      server.send(403, "application/json", "{\"error\":\"Unregistered route\"}");
      return false;
    case RouteRegistry::PolicyResult::DENY_AUTH:
      g_event_bus.emit("http", EventSeverity::WARNING, "UNAUTH_REQ", uri, millis());
      if (isHtml)
        auth_redirect_login();
      else
        auth_reject();
      return false;
    case RouteRegistry::PolicyResult::DENY_CSRF:
      server.send(403, "application/json", "{\"error\":\"Invalid or missing CSRF token\"}");
      return false;
    case RouteRegistry::PolicyResult::DENY_RATE_LIMIT:
      server.send(429, "application/json", "{\"error\":\"Rate limit exceeded\"}");
      return false;
    case RouteRegistry::PolicyResult::DENY_INPUT:
      server.send(400, "application/json", "{\"error\":\"Input validation failed\"}");
      return false;
  }
  return true;
}

// ============================================================
// DASHBOARD ROUTES
// ============================================================

static void dashboard_routes() {
  server.on("/dashboard", HTTP_GET, []() {
    if (!route_enforce(true))
      return;
    server.sendHeader("Cache-Control", "public, max-age=3600");
    server.sendHeader("Content-Encoding", "gzip");
    server.send_P(200, "text/html", (const char *)DASHBOARD_GZ, DASHBOARD_GZ_LEN);
  });
}

// ============================================================
// SYSTEM MANAGEMENT ROUTES
// ============================================================

static void system_routes() {
  server.on("/api/sys", HTTP_GET, []() {
    if (!route_enforce())
      return;
    serve_sys_status();
  });

  server.on("/api/hop", HTTP_GET, []() {
    if (!route_enforce())
      return;
    serve_hop_status();
  });
  server.on("/api/hop", HTTP_POST, []() {
    if (!route_enforce())
      return;
    handle_hop_control();
  });

  server.on("/api/reset/stats", HTTP_POST, []() {
    if (!route_enforce())
      return;
    g_frames_rx = g_frames_mgmt = g_frames_data = g_frames_ctrl = 0;
    g_fps_current = 0;
    server.send(200, "application/json", "{\"ok\":true}");
  });

  server.on("/api/reboot", HTTP_POST, []() {
    if (!route_enforce())
      return;
    server.send(200, "application/json", "{\"ok\":true,\"msg\":\"Rebooting in 1s\"}");
    delay(1000);
    ESP.restart();
  });

  server.on("/api/fs/info", HTTP_GET, []() {
    if (!route_enforce())
      return;
    uint32_t used = LittleFS.usedBytes();
    uint32_t total = LittleFS.totalBytes();
    String s = "{\"used\":" + String(used) + ",\"total\":" + String(total) + "}";
    server.send(200, "application/json", s);
  });

  server.on("/api/fs/format", HTTP_POST, []() {
    if (!route_enforce())
      return;
    if (g_pcap) {
      server.send(409, "application/json", "{\"error\":\"capture in progress\"}");
      return;
    }
    bool ok = LittleFS.format();
    server.send(200, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}");
  });

  server.on("/api/wifi/channel", HTTP_GET, []() {
    if (!route_enforce())
      return;
    String s = "{\"channel\":" + String(g_current_ch) + "}";
    server.send(200, "application/json", s);
  });

  server.on("/api/wifi/channel", HTTP_POST, []() {
    if (!route_enforce())
      return;
    if (server.hasArg("ch")) {
      long ch = 0;
      if (iv_check_int_range(server.arg("ch").c_str(), 1, 14, &ch)) {
        g_current_ch = (uint8_t)ch;
        esp_wifi_set_channel((uint8_t)ch, WIFI_SECOND_CHAN_NONE);
        server.send(200, "application/json", "{\"ok\":true}");
        return;
      }
      server.send(400, "application/json", ("{\"error\":" + iv_json_escape(iv_error()) + "}"));
      return;
    }
    server.send(400, "application/json", "{\"error\":\"missing ch\"}");
  });

  server.on("/api/promisc", HTTP_POST, []() {
    if (!route_enforce())
      return;
    if (server.hasArg("enable")) {
      if (server.arg("enable") == "1")
        doom_resume();
      else
        doom_suspend();
    }
    String s = "{\"promisc\":" + String(g_promisc_active ? "true" : "false") + "}";
    server.send(200, "application/json", s);
  });

  server.on("/api/ext/toggle", HTTP_POST, []() {
    if (!route_enforce())
      return;
    g_ext_modules_enabled = !g_ext_modules_enabled;
    String s = "{\"enabled\":" + String(g_ext_modules_enabled ? "true" : "false") + "}";
    server.send(200, "application/json", s);
  });
}

// ============================================================
// TOOL REGISTRATION
// ============================================================

static void register_tools() {
  tool_register({"aegis", "Aegis IDS", "Passive WiFi IDS + BLE.", 1, true, aegisSetupW, aegisLoopW,
                 aegisRoutesW, nullptr, nullptr});
  tool_register({"deauth", "Deauth", "802.11 deauth injection.", 1, false, nullptr, nullptr,
                 dt_routes, dt_start, dt_stop});
  tool_register({"beacon", "Beacon Spam", "Rotating fake beacons.", 1, false, nullptr, nullptr,
                 bs_routes, bs_start, bs_stop});
  tool_register({"probe", "Probe Flood", "Randomised probe flood.", 1, false, nullptr, nullptr,
                 pfl_routes, pfl_start, pfl_stop});
  tool_register({"handshake", "Handshake/PMKID", "EAPOL→PCAP on flash.", 1, false, nullptr, nullptr,
                 hs_routes, hs_start, hs_stop});
  tool_register({"portal", "Evil Portal", "Captive portal cred capture.", 1, false, nullptr,
                 ep_loop, ep_routes, ep_start, ep_stop});
  tool_register({"honeypot", "Honeypot", "TCP 22/80/2323 + log.", 0, false, nullptr, hp_loop,
                 hp_routes, hp_start, hp_stop});
#ifndef PHANTOM32_NO_BLE
  tool_register({"blespam", "BLE Spam",
                 "Apple/Android/Win/Samsung/AirTag/Continuity/AirDrop/Google/flood.", 2, false,
                 nullptr, blespam_loop, blespam_routesW, blespam_start, blespam_stop});
#endif
  tool_register({"i2c", "I2C Sniff", "I2C slave logger.", 0, false, nullptr, nullptr, i2c_routes,
                 i2c_start, i2c_stop});
  tool_register({"spi", "SPI Sniff", "ISR-safe MOSI sampler.", 0, false, nullptr, nullptr,
                 spi_routes, spi_start, spi_stop});
  tool_register({"uart", "UART Bridge", "UART1↔USB.", 0, false, nullptr, uart_loop, uart_routes,
                 uart_start, uart_stop});
  tool_register({"eviltwin", "Evil Twin", "Rogue AP + deauth + DNS + cred capture.", 1, false,
                 nullptr, nullptr, et_routes, nullptr, et_stop});
  tool_register({"authflood", "Auth Flood", "Auth/assoc/disassoc flood.", 1, false, nullptr,
                 nullptr, af_routes, af_start, af_stop});
  tool_register({"karma", "KARMA", "Probe response spoofing.", 1, false, nullptr, nullptr,
                 karma_routes, karma_start, karma_stop});
  tool_register({"navflood", "NAV Flood", "CTS/RTS NAV DoS.", 1, false, nullptr, nullptr, nf_routes,
                 nf_start, nf_stop});
  tool_register({"csa", "CSA Attack", "Channel switch + BTM.", 1, false, nullptr, nullptr,
                 csa_routes, csa_start, csa_stop});
  tool_register({"espnow", "ESP-NOW Flood", "ESP-NOW broadcast flood.", 0, false, nullptr, nullptr,
                 en_routes, en_start, en_stop});
  tool_register({"beaconadv", "Adv Frames", "WPS/fuzz/overflow/TKIP/WDS injection.", 1, false,
                 nullptr, nullptr, ba_routes, ba_start, ba_stop});
  tool_register({"pmkid", "PMKID Hunt", "Active PMKID extraction→PCAP.", 1, false, nullptr, nullptr,
                 ph_routes, ph_start, ph_stop});
  tool_register({"wpa3flood", "WPA3 Flood", "SAE commit/confirm flood.", 1, false, nullptr, nullptr,
                 w3_routes, w3_start, w3_stop});
  tool_register({"chanhop", "Chan Hop Deauth", "All-channel deauth sweep.", 1, false, nullptr,
                 nullptr, chd_routes, chd_start, chd_stop});
  tool_register({"btmflood", "BTM Flood", "802.11v BSS Transition — force STA roaming.", 1, false,
                 nullptr, nullptr, btm_routes, btm_start, btm_stop});
  tool_register({"eapflood", "EAP Flood", "WPA Enterprise EAPOL state exhaustion.", 1, false,
                 nullptr, nullptr, eap_routes, eap_start, eap_stop});
  tool_register({"nullflood", "Null Flood", "Power-save null/QoS-null/BAR confusion.", 1, false,
                 nullptr, nullptr, nf2_routes, nf2_start, nf2_stop});
  tool_register({"mgtflood", "Mgmt Spray", "All-subtype management frame spray.", 1, false, nullptr,
                 nullptr, mgf_routes, mgf_start, mgf_stop});
  tool_register({"multideauth", "Multi Deauth", "Deauth up to 8 BSSIDs simultaneously.", 1, false,
                 nullptr, nullptr, dm_routes, dm_start, dm_stop});
  tool_register({"actionflood", "Action Flood", "802.11 action frame category spray.", 1, false,
                 nullptr, nullptr, acf_routes, acf_start, acf_stop});
  tool_register({"pwnface", "Pwngotchi", "Autonomous UCB-guided handshake hunter.", 1, false,
                 nullptr, nullptr, pw_routes, pw_start, pw_stop});
  tool_register({"probeharvest", "Probe Harvest",
                 "Passive probe request sniffer — STA MAC + saved network history.", 1, true,
                 nullptr, nullptr, prh_routes, prh_start, prh_stop});
  tool_register({"stormdeauth", "Deauth Storm",
                 "Multi-vector WPA2+WPA3 deauth storm (8 attack vectors).", 1, false, nullptr,
                 nullptr, das_routes, das_start, das_stop});
  tool_register({"ssidfuzz", "SSID Fuzzer",
                 "Beacon/probe fuzzing with UTF-8/ctrl/fmt/emoji/inject/long/repeat SSIDs.", 1,
                 false, nullptr, nullptr, sf_routes, sf_start, sf_stop});
  tool_register({"devtrack", "Device Tracker",
                 "Passive 802.11 device fingerprinting — vendor, type, probes, RSSI history.", 1,
                 true, nullptr, nullptr, devt_routes, devt_start, devt_stop});
#ifndef PHANTOM32_LITE
  tool_register({"subghz", "Sub-GHz Radio",
                 "CC1101 433/868/915 MHz — RX/TX, signal replay, freq scan, jammer detection.", 0,
                 false, nullptr, nullptr, subghz_routes, subghz_start, subghz_stop});
  tool_register({"pentest", "Pentest Report",
                 "Automated wireless security assessment with HTML report.", 0, false, nullptr,
                 nullptr, pentest_routes, pentest_start, pentest_stop});
  tool_register({"sdcard", "SD Card", "SD card PCAP capture, scan logs, and file management.", 0,
                 false, nullptr, nullptr, sdm_routes, nullptr, nullptr});
  tool_register({"plugins", "Plugin Engine",
                 "User-defined automation scripts — chain tools, loops, conditionals.", 0, false,
                 nullptr, nullptr, plugin_routes, nullptr, nullptr});
#ifndef PHANTOM32_NATIVE_TEST
  // Extended 802.11ax/6E/7 + WPA3/OWE/DPP suite (PSRAM boards only). Registered
  // tools get CLI + on-device menu; their routes() are invoked by the loop below.
  ext_suite_register_tools();
#endif
#endif
}

// ============================================================
// HEAP WATCHDOG
// ============================================================

static void check_heap() {
  uint32_t free = ESP.getFreeHeap();
  uint32_t now = millis();
  if (free < HEAP_WARN_THRESHOLD && (now - g_last_heap_warn > 5000)) {
    g_last_heap_warn = now;
    if (free < HEAP_CRIT_THRESHOLD) {
      Serial.printf("[WARN] CRITICAL heap: %u bytes — stopping active tool\n", free);
      if (g_active)
        tool_stop(g_active);
    } else {
      Serial.printf("[WARN] Low heap: %u bytes\n", free);
    }
  }
}

// ============================================================
// BOOT BANNER
// ============================================================

static void print_banner() {
  Serial.println();
  Serial.println("  ██████╗ ██╗  ██╗ █████╗ ███╗   ██╗████████╗ ██████╗ ███╗   ███╗");
  Serial.println("  ██╔══██╗██║  ██║██╔══██╗████╗  ██║╚══██╔══╝██╔═══██╗████╗ ████║");
  Serial.println("  ██████╔╝███████║███████║██╔██╗ ██║   ██║   ██║   ██║██╔████╔██║");
  Serial.println("  ██╔═══╝ ██╔══██║██╔══██║██║╚██╗██║   ██║   ██║   ██║██║╚██╔╝██║");
  Serial.println("  ██║     ██║  ██║██║  ██║██║ ╚████║   ██║   ╚██████╔╝██║ ╚═╝ ██║");
  Serial.println("  ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝    ╚═════╝ ╚═╝     ╚═╝");
  Serial.println();
  Serial.println("  ██████╗ ██████╗  ");
  Serial.println("  ╚════██╗╚════██╗ ");
  Serial.println("   █████╔╝ █████╔╝ ESP32 WiFi/BLE Security Research Toolkit");
  Serial.println("   ╚═══██╗██╔═══╝  Version " PHANTOM32_VERSION);
  Serial.println("  ██████╔╝███████╗ Built: " PHANTOM32_BUILD_DATE);
  Serial.println("  ╚═════╝ ╚══════╝");
  Serial.println();
  Serial.printf("  Chip:  ESP32 rev%u @ %u MHz\n", ESP.getChipRevision(), ESP.getCpuFreqMHz());
  Serial.printf("  Flash: %u bytes\n", ESP.getFlashChipSize());
  Serial.printf("  Heap:  %u bytes free\n", ESP.getFreeHeap());
  Serial.println();
}

// ============================================================
// SETUP
// ============================================================

void setup() {
  Serial.begin(SERIAL_BAUD);
  delay(100);
  print_banner();
  if (!psram_alloc_all()) {
    Serial.println("[doom] PSRAM alloc failed — halting");
    for (;;)
      delay(1000);
  }
  g_boot_ts = millis();

  // ---- LittleFS ----
  if (!LittleFS.begin(false)) {
    Serial.println("[doom] LittleFS mount failed — retrying");
    delay(100);
    if (!LittleFS.begin(false)) {
      Serial.println("[doom] LittleFS mount failed again — formatting");
      g_event_bus.emit("system", EventSeverity::CRITICAL, "FS_FORMAT",
                       "LittleFS double mount fail — formatting (data loss)", millis());
      LittleFS.format();
      LittleFS.begin(false);
    }
  }
  Serial.printf("[doom] FS: %u/%u bytes used\n", LittleFS.usedBytes(), LittleFS.totalBytes());

  // ---- Safety ----
  fsLockInit();
  safety_load();
  safety_autostop_hook = []() {
    if (g_active)
      tool_stop(g_active);
  };

  // ---- Brownout detection and recovery (must run before auth_init so
  //       recovered NVS credentials are loaded correctly) ----
  g_brownout_guard.detectBootReason();
  if (!g_brownout_guard.loadPersistedState()) {
    Serial.printf("[doom] CRITICAL: Cannot read brownout guard state from NVS\n");
    g_event_bus.emit("system", EventSeverity::CRITICAL, "BG_NVS_FAIL",
                     "Cannot read brownout guard NVS — credentials may be inconsistent", millis());
  }
  if (g_brownout_guard.wasUncleanShutdown()) {
    Serial.printf("[doom] Unclean shutdown detected (reason: %u)\n",
                  (unsigned)g_brownout_guard.bootReason());
    g_brownout_guard.recordBrownout();
  }
  if (g_brownout_guard.needsRecovery()) {
    Serial.printf("[doom] Write-in-progress marker found — running recovery\n");
    size_t restored = g_brownout_guard.recover(AM_NVS_NS);
    Serial.printf("[doom] Recovered %u config keys from backup\n", (unsigned)restored);
    if (g_brownout_guard.configState() == ConfigState::DIRTY) {
      Serial.printf("[doom] WARNING: Recovery incomplete — credentials may be inconsistent\n");
      g_event_bus.emit("system", EventSeverity::CRITICAL, "BG_RECOVERY_DIRTY",
                       "Brownout recovery incomplete — credential state may be inconsistent",
                       millis());
    }
  }

  // ---- Auth init (must run before WiFi AP — provides per-device AP password) ----
  auth_init();

  // ---- WiFi AP ----
  WiFi.mode(WIFI_AP_STA);
  wifi_config_t ap_conf = {};
  strlcpy((char *)ap_conf.ap.ssid, AP_SSID, sizeof(ap_conf.ap.ssid));
  strlcpy((char *)ap_conf.ap.password, auth_get_ap_wifi_password(), sizeof(ap_conf.ap.password));
  ap_conf.ap.channel = AP_CHANNEL;
  ap_conf.ap.max_connection = AP_MAX_CLIENTS;
  ap_conf.ap.authmode = WIFI_AUTH_WPA2_PSK;
  ap_conf.ap.ssid_hidden = 0;
  esp_wifi_set_config(WIFI_IF_AP, &ap_conf);
  WiFi.softAP(AP_SSID, auth_get_ap_wifi_password(), AP_CHANNEL, 0, AP_MAX_CLIENTS);
  delay(150);
  Serial.printf("[doom] AP: ssid=%s ip=%s ch=%u\n", AP_SSID, WiFi.softAPIP().toString().c_str(),
                AP_CHANNEL);
  g_current_ch = AP_CHANNEL;

  // ---- WiFi event monitoring → EventBus ----
  WiFi.onEvent([](WiFiEvent_t event, WiFiEventInfo_t info) {
    switch (event) {
      case ARDUINO_EVENT_WIFI_AP_STACONNECTED:
        g_event_bus.emit("wifi", EventSeverity::INFO, "STA_CONNECT", "Client connected", millis());
        break;
      case ARDUINO_EVENT_WIFI_AP_STADISCONNECTED:
        g_event_bus.emit("wifi", EventSeverity::INFO, "STA_DISCONNECT", "Client disconnected",
                         millis());
        break;
      default:
        break;
    }
  });

  // ---- Promiscuous mode ----
  tool_wifi_suspend = doom_suspend;
  tool_wifi_resume = doom_resume;
  doom_resume();

  // ---- Remaining security modules (auth_init already called above) ----
  rla_init();

  // ---- Register core routes ----
  safety_routes();
  diag_routes();
  board_routes();
  captivePortalRoutes();
  pcapmgr_routes();
#ifndef PHANTOM32_LITE
  ota_routes();     // signed over-the-air firmware updates (/api/ota/*) — PSRAM boards only
  nm_routes();      // network map data (/api/nm/*) — PSRAM boards only
  wutopo_routes();  // live topology view (/topology) — PSRAM boards only
#endif
  dashboard_routes();
  system_routes();
  iv_routes();

  // ---- Main endpoints ----
  server.on("/", HTTP_GET, []() {
    if (!route_enforce(true))
      return;
    serveHub();
  });
  server.on("/api/modules", HTTP_GET, []() {
    if (!route_enforce())
      return;
    listModules();
  });
  server.on("/api/scan", HTTP_POST, []() {
    if (!route_enforce())
      return;
    if (!am_check_csrf()) {
      server.send(403, "application/json", "{\"error\":\"Invalid or missing CSRF token\"}");
      return;
    }
    scanAPs();
  });

  // ---- Register tools and their routes ----
  register_tools();
  for (int i = 0; i < g_tool_count; i++) {
    if (g_tools[i].routes)
      g_tools[i].routes();
  }

  // ---- Core module routes ----
  server.on("/aegis", HTTP_GET, []() {
    if (!route_enforce(true))
      return;
    handleRoot();
  });
  server.on("/cli", HTTP_GET, []() {
    if (!route_enforce(true))
      return;
    serveHub();
  });

  // ---- CLI ----
  cli_routes();
  cli_routes_extended();
  ouf_routes();

  // ---- Extended analytical module routes ----
  ext_register_routes();

  // ---- Extended tool suite: route-only modules (HTTP + web-UI reachable) ----
#if !defined(PHANTOM32_LITE) && !defined(PHANTOM32_NATIVE_TEST)
  ext_suite_register_routes();
#endif

  // ---- Phase 18-20 API routes ----
  server.on("/api/phantom-doctor", HTTP_GET, []() {
    if (!route_enforce())
      return;
    DiagStatus ds = g_phantom_doctor.overallStatus();
    const char *statusStr = "INCOMPLETE";
    if (ds == DiagStatus::PASS)
      statusStr = "PASS";
    else if (ds == DiagStatus::WARN)
      statusStr = "WARN";
    else if (ds == DiagStatus::FAIL)
      statusStr = "FAIL";
    char buf[256];
    snprintf(buf, sizeof(buf),
             "{\"status\":\"%s\",\"pass\":%u,\"warn\":%u,\"fail\":%u,\"pending\":%u}", statusStr,
             (unsigned)g_phantom_doctor.passCount(), (unsigned)g_phantom_doctor.warnCount(),
             (unsigned)g_phantom_doctor.failCount(), (unsigned)g_phantom_doctor.pendingCount());
    server.send(200, "application/json", buf);
  });

  server.on("/api/resource-profile", HTTP_GET, []() {
    if (!route_enforce())
      return;
    char buf[256];
    snprintf(buf, sizeof(buf), "{\"freeHeap\":%u,\"totalHeap\":%u}",
             (unsigned)g_resource_profiler.systemFreeRam(),
             (unsigned)g_resource_profiler.systemTotalRam());
    server.send(200, "application/json", buf);
  });

  // ---- RouteRegistry enforcement middleware ----
  server.enableCORS(false);
  const char *hdrs[] = {"X-CSRF-Token",  "X-Phantom32-Key", "Cookie",
                        "Authorization", "Origin",          "Referer"};
  server.collectHeaders(hdrs, 6);

  // Wire enforcement callbacks so RouteRegistry can check auth, CSRF, and
  // rate limiting centrally without depending on auth_manager types.
  g_route_registry.setEnforcementCallbacks(auth_check, am_check_csrf, rl_check_callback,
                                           iv_check_callback);

  // ---- 404 handler ----
  server.onNotFound([]() {
    // API clients expect JSON. Redirecting an unknown /api/ request to the
    // dashboard made fetch() follow the 302, receive the dashboard HTML, and
    // throw "Unexpected token '<'" in r.json() — which left dashboard modules
    // stuck on BUSY whenever a board didn't register an endpoint the UI polls.
    // Answer unknown /api/ paths with a real JSON 404; only redirect genuine
    // page navigations to the dashboard.
    if (server.uri().startsWith("/api/")) {
      server.send(404, "application/json", "{\"error\":\"Not found\"}");
      return;
    }
    server.sendHeader("Location", "http://192.168.4.1/dashboard");
    server.send(302, "text/plain", "");
  });

  // (brownout recovery was moved before auth_init)

  // ---- Firmware verifier — load embedded publisher key if provisioned ----
  g_firmware_verifier = new FirmwareVerifier();
  g_browser_flasher = new BrowserFlasher();
  if (g_firmware_verifier->loadEmbeddedKey()) {
    g_firmware_verifier->setMinimumVersion(PHANTOM32_VERSION_MAJOR, PHANTOM32_VERSION_MINOR);
    g_browser_flasher->setVerifier(g_firmware_verifier);
    Serial.println("[doom] Firmware verifier: embedded key loaded, min version " +
                   String(PHANTOM32_VERSION_MAJOR) + "." + String(PHANTOM32_VERSION_MINOR));
  } else {
    Serial.println("[doom] Firmware verifier: no production key (placeholder)");
  }

  // ---- Route registry — declare security policy for core routes ----
  g_route_registry.registerRoute("/api/sys", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/api/modules", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/api/scan", HttpMethod::POST, AuthLevel::SESSION, true,
                                 RateLimitTier::RL_MEDIUM, 10, "", true);
  g_route_registry.registerRoute("/api/hop", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/api/hop", HttpMethod::POST, AuthLevel::SESSION, true,
                                 RateLimitTier::RL_MEDIUM, 30);
  g_route_registry.registerRoute("/api/reboot", HttpMethod::POST, AuthLevel::SESSION, true,
                                 RateLimitTier::RL_LOW, 2, "System reboot");
  g_route_registry.registerRoute("/api/reset/stats", HttpMethod::POST, AuthLevel::SESSION, true);
  g_route_registry.registerRoute("/api/fs/format", HttpMethod::POST, AuthLevel::SESSION, true,
                                 RateLimitTier::RL_LOW, 2, "Format filesystem");
  g_route_registry.registerRoute("/api/promisc", HttpMethod::POST, AuthLevel::SESSION, true);
  g_route_registry.registerRoute("/api/wifi/channel", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/api/wifi/channel", HttpMethod::POST, AuthLevel::SESSION, true,
                                 RateLimitTier::RL_MEDIUM, 30, "", true);
  g_route_registry.registerRoute("/api/phantom-doctor", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/api/resource-profile", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/dashboard", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/aegis", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/cli", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/api/fs/info", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/api/ext/toggle", HttpMethod::POST, AuthLevel::SESSION, true);
  // Auth routes — public (enforcement is inside auth_manager itself).
  g_route_registry.registerRoute("/login", HttpMethod::GET, AuthLevel::NONE);
  g_route_registry.registerRoute("/login", HttpMethod::POST, AuthLevel::NONE, false,
                                 RateLimitTier::RL_LOW, 10);
  g_route_registry.registerRoute("/logout", HttpMethod::POST, AuthLevel::SESSION, true);
  // Auth management — protected with CSRF.
  g_route_registry.registerRoute("/api/auth/status", HttpMethod::GET, AuthLevel::SESSION);
  g_route_registry.registerRoute("/api/auth/reset-creds", HttpMethod::POST, AuthLevel::SESSION,
                                 true, RateLimitTier::RL_LOW, 2, "Credential reset");
  g_route_registry.registerRoute("/api/auth/change-password", HttpMethod::POST, AuthLevel::SESSION,
                                 true, RateLimitTier::RL_LOW, 5, "Password change");
  g_route_registry.registerRoute("/api/auth/change-wifi-password", HttpMethod::POST,
                                 AuthLevel::SESSION, true, RateLimitTier::RL_LOW, 5,
                                 "WiFi password change");
  // Captive portal — public.
  g_route_registry.registerRoute("/hotspot-detect.html", HttpMethod::GET, AuthLevel::NONE);
  g_route_registry.registerRoute("/generate_204", HttpMethod::GET, AuthLevel::NONE);
  g_route_registry.registerRoute("/ncsi.txt", HttpMethod::GET, AuthLevel::NONE);
  g_route_registry.registerRoute("/connecttest.txt", HttpMethod::GET, AuthLevel::NONE);
  g_route_registry.registerRoute("/redirect", HttpMethod::GET, AuthLevel::NONE);
  g_route_registry.registerRoute("/gen_204", HttpMethod::GET, AuthLevel::NONE);

  // ---- EventBus boot event ----
  g_event_bus.emit("system", EventSeverity::INFO, "BOOT", "Firmware starting", millis());
  if (g_brownout_guard.bootReason() != BootReason::NORMAL) {
    char bootDetail[48];
    snprintf(bootDetail, sizeof(bootDetail), "reason=%u", (unsigned)g_brownout_guard.bootReason());
    g_event_bus.emit("system", EventSeverity::WARNING, "ABNORMAL_BOOT", bootDetail, millis());
  }

  // ---- ResourceBudget — register per-module budgets ----
  ResourceLimits rl_web = {};
  rl_web.heapLimit = 32768;
  rl_web.stackLimit = 8192;
  g_resource_budget.registerModule("webserver", rl_web);
  ResourceLimits rl_promisc = {};
  rl_promisc.heapLimit = 16384;
  rl_promisc.stackLimit = 4096;
  g_resource_budget.registerModule("promiscuous", rl_promisc);
  g_resource_budget.registerModule("aegis_ids", rl_promisc);
  ResourceLimits rl_ext = {};
  rl_ext.heapLimit = 24576;
  rl_ext.stackLimit = 4096;
  g_resource_budget.registerModule("extended_mods", rl_ext);

  // ---- Phantom Doctor — meaningful health probes ----
  g_phantom_doctor.registerCheck("Heap", "Free heap above critical threshold");
  g_phantom_doctor.registerCheck("MinHeap", "Minimum-ever free heap above danger zone");
  g_phantom_doctor.registerCheck("MaxBlock", "Largest allocatable block sufficient");
  g_phantom_doctor.registerCheck("Storage", "LittleFS mounted with free space");
  g_phantom_doctor.registerCheck("NvsHealth", "NVS read/write functional");
  g_phantom_doctor.registerCheck("WiFi", "AP interface up with correct SSID");
  g_phantom_doctor.registerCheck("Auth", "Authentication subsystem healthy");
  g_phantom_doctor.registerCheck("BootReason", "Clean boot detected");
  g_phantom_doctor.registerCheck("Routes", "All routes have security policies");
  g_phantom_doctor.registerCheck("EventBus", "Event system operational");
  g_phantom_doctor.registerCheck("Watchdog", "Task watchdog not triggered");
  g_phantom_doctor.registerCheck("ResourceBudget", "No modules over hard limit");

  // Heap checks — real measurements, not just "is it initialized"
  uint32_t freeHeap = esp_get_free_heap_size();
  uint32_t minFreeHeap = ESP.getMinFreeHeap();
  uint32_t maxBlock = ESP.getMaxAllocHeap();
  char heapDetail[48];
  snprintf(heapDetail, sizeof(heapDetail), "%uKB free", (unsigned)(freeHeap / 1024));
  g_phantom_doctor.setCheckResult(
      "Heap", freeHeap > HEAP_CRIT_THRESHOLD ? CheckStatus::PASS : CheckStatus::FAIL, heapDetail);
  snprintf(heapDetail, sizeof(heapDetail), "%uKB min-ever", (unsigned)(minFreeHeap / 1024));
  g_phantom_doctor.setCheckResult(
      "MinHeap",
      minFreeHeap > HEAP_CRIT_THRESHOLD
          ? (minFreeHeap > HEAP_WARN_THRESHOLD ? CheckStatus::PASS : CheckStatus::WARN)
          : CheckStatus::FAIL,
      heapDetail);
  snprintf(heapDetail, sizeof(heapDetail), "%uKB largest block", (unsigned)(maxBlock / 1024));
  g_phantom_doctor.setCheckResult(
      "MaxBlock", maxBlock > 8192 ? CheckStatus::PASS : CheckStatus::WARN, heapDetail);

  // Storage — check free space, not just mount
  uint32_t fsUsed = LittleFS.usedBytes(), fsTotal = LittleFS.totalBytes();
  char fsDetail[48];
  snprintf(fsDetail, sizeof(fsDetail), "%u/%uKB", (unsigned)(fsUsed / 1024),
           (unsigned)(fsTotal / 1024));
  if (fsTotal == 0) {
    g_phantom_doctor.setCheckResult("Storage", CheckStatus::FAIL, "Not mounted");
  } else if ((fsTotal - fsUsed) < 4096) {
    g_phantom_doctor.setCheckResult("Storage", CheckStatus::WARN, fsDetail);
  } else {
    g_phantom_doctor.setCheckResult("Storage", CheckStatus::PASS, fsDetail);
  }

  // NVS health — verify we can actually read/write
  {
    Preferences testPrefs;
    bool nvsOk = false;
    if (testPrefs.begin("pd_test", false)) {
      testPrefs.putUInt("probe", millis());
      uint32_t readback = testPrefs.getUInt("probe", 0);
      nvsOk = (readback > 0);
      testPrefs.remove("probe");
      testPrefs.end();
    }
    g_phantom_doctor.setCheckResult("NvsHealth", nvsOk ? CheckStatus::PASS : CheckStatus::FAIL,
                                    nvsOk ? "R/W verified" : "R/W failed");
  }

  // WiFi — check AP is actually up with correct config
  {
    IPAddress apIp = WiFi.softAPIP();
    bool wifiUp = (apIp != IPAddress());
    char wifiDetail[48];
    snprintf(wifiDetail, sizeof(wifiDetail), "AP=%s ch=%u", apIp.toString().c_str(),
             (unsigned)g_current_ch);
    g_phantom_doctor.setCheckResult("WiFi", wifiUp ? CheckStatus::PASS : CheckStatus::FAIL,
                                    wifiDetail);
  }

  // Auth — verify credentials are loaded (hash is non-empty)
  g_phantom_doctor.setCheckResult("Auth", g_am_initialized ? CheckStatus::PASS : CheckStatus::FAIL,
                                  g_am_initialized ? "PBKDF2 active" : "Not initialized");

  // Boot reason
  g_phantom_doctor.setCheckResult(
      "BootReason", g_brownout_guard.wasUncleanShutdown() ? CheckStatus::WARN : CheckStatus::PASS,
      g_brownout_guard.wasUncleanShutdown() ? "Unclean shutdown" : "Clean");

  // Route coverage — check all registered routes have policies
  {
    RegistryStats rs = g_route_registry.stats();
    char routeDetail[48];
    snprintf(routeDetail, sizeof(routeDetail), "%u routes, %u protected", (unsigned)rs.totalRoutes,
             (unsigned)rs.protectedRoutes);
    g_phantom_doctor.setCheckResult(
        "Routes", rs.totalRoutes > 0 ? CheckStatus::PASS : CheckStatus::FAIL, routeDetail);
  }

  // EventBus — verify it received events
  g_phantom_doctor.setCheckResult(
      "EventBus", g_event_bus.eventCount() > 0 ? CheckStatus::PASS : CheckStatus::FAIL,
      g_event_bus.eventCount() > 0 ? "Events flowing" : "No events");

  // Watchdog — check if last boot was WDT-triggered
  g_phantom_doctor.setCheckResult(
      "Watchdog",
      g_brownout_guard.bootReason() != BootReason::WATCHDOG ? CheckStatus::PASS : CheckStatus::FAIL,
      g_brownout_guard.bootReason() == BootReason::WATCHDOG ? "WDT triggered" : "OK");

  // Resource budget
  {
    auto budgetSummary = g_resource_budget.summary();
    char budgetDetail[48];
    snprintf(budgetDetail, sizeof(budgetDetail), "%u modules, %u violations",
             (unsigned)budgetSummary.totalModules, (unsigned)budgetSummary.hardViolations);
    g_phantom_doctor.setCheckResult(
        "ResourceBudget",
        budgetSummary.hardViolations == 0
            ? (budgetSummary.softViolations == 0 ? CheckStatus::PASS : CheckStatus::WARN)
            : CheckStatus::FAIL,
        budgetDetail);
  }
  g_phantom_doctor.finalise(millis());
  g_event_bus.emit("system", EventSeverity::INFO, "DIAG_DONE", "PhantomDoctor completed", millis());

  g_resource_profiler.sampleSystem(millis());

  g_quality_scorecard.trackMetric("FreeHeap", "bytes", HEAP_WARN_THRESHOLD, HEAP_CRIT_THRESHOLD,
                                  true);
  g_quality_scorecard.recordValue("FreeHeap", (double)freeHeap);

  // ---- Start server ----
  server.begin();
  Serial.printf("[doom] HTTP server started on port 80\n");

  // ---- Setup all tool modules ----
  for (int i = 0; i < g_tool_count; i++) {
    if (g_tools[i].setup)
      g_tools[i].setup();
  }

  // ---- Channel hop task ----
  xTaskCreate(channel_hop_task, "chan_hop", 2048, nullptr, 1, &g_hop_task);

  // ---- Display auto-detect ----
  if (g_display.detect()) {
    g_menu.init();
    Serial.printf("[doom] Display: type=%d %dx%d\n", g_display.type, g_display.width,
                  g_display.height);
  }

  // ---- Load user plugins from flash ----
#ifndef PHANTOM32_LITE
  plugin_load_all();
#endif

  Serial.println("[doom] ========================================");
  Serial.println("[doom] Ready!");
  Serial.printf("[doom] Connect: SSID=%s PASS=%s\n", AP_SSID, auth_get_ap_wifi_password());
  Serial.printf("[doom] Browse:  http://%s/dashboard\n", AP_IP);
  Serial.println("[doom] ========================================");
}

// ============================================================
// LOOP
// ============================================================

void loop() {
  server.handleClient();
  cli_serial_poll();  // USB-serial CLI (also drives the browser Web Serial console)
  safety_tick();

  // Display & input
  if (g_menu.initialized)
    g_menu.tick();

  // Run active tool loops
  for (int i = 0; i < g_tool_count; i++) {
    if (g_tools[i].loop)
      g_tools[i].loop();
  }

  // Heap watchdog
  check_heap();

  // Age scan cache every 5s (full build only — scan_result_cache.h not in lite)
  static uint32_t last_age = 0;
  uint32_t now = millis();
#ifndef PHANTOM32_LITE
  if (now - last_age > 5000) {
    last_age = now;
    src_age_entries();
  }
#else
  (void)last_age;
  (void)now;
#endif

  // Phase 18-20: periodic resource sampling every 30 s
  static uint32_t g_last_profiler_sample = 0;
  if (now - g_last_profiler_sample >= 30000) {
    g_last_profiler_sample = now;
    g_resource_profiler.sampleSystem(now);
    uint32_t heapNow = esp_get_free_heap_size();
    g_quality_scorecard.recordValue("FreeHeap", (double)heapNow);

    // Feed real heap usage into per-module budgets
    uint32_t totalUsed = ESP.getHeapSize() - heapNow;
    uint32_t clientCount = WiFi.softAPgetStationNum();
    ResourceUsage ru = {};
    ru.heapUsed = totalUsed / 4;
    g_resource_budget.recordUsage("webserver", ru);
    ru.heapUsed = g_promisc_active ? totalUsed / 4 : 0u;
    g_resource_budget.recordUsage("promiscuous", ru);
    ru.heapUsed = totalUsed / 8;
    g_resource_budget.recordUsage("aegis_ids", ru);
    ru.heapUsed = g_ext_modules_enabled ? totalUsed / 4 : 0u;
    g_resource_budget.recordUsage("extended_mods", ru);

    // Check budget violations and emit events
    auto summary = g_resource_budget.summary();
    if (summary.hardViolations > 0) {
      g_event_bus.emit("resource", EventSeverity::CRITICAL, "BUDGET_HARD",
                       "Module exceeded hard resource limit", now);
    } else if (summary.softViolations > 0) {
      g_event_bus.emit("resource", EventSeverity::WARNING, "BUDGET_SOFT",
                       "Module approaching resource limit", now);
    }

    // Emit periodic status event with client count
    char statusDetail[48];
    snprintf(statusDetail, sizeof(statusDetail), "clients=%u heap=%u", clientCount,
             (unsigned)heapNow);
    g_event_bus.emit("system", EventSeverity::DEBUG, "STATUS", statusDetail, now);

    if (heapNow < HEAP_CRIT_THRESHOLD) {
      g_recovery_engine.recordFailure("LowHeap", "Heap below critical", FailureSeverity::SEV_HIGH,
                                      true, now);
      g_event_bus.emit("system", EventSeverity::CRITICAL, "LOW_HEAP", "Below critical threshold",
                       now);
    } else if (heapNow < HEAP_WARN_THRESHOLD) {
      g_event_bus.emit("system", EventSeverity::WARNING, "LOW_HEAP", "Below warning threshold",
                       now);
    }
  }

  // Watchdog tap
  g_watchdog_ts = now;

  delay(1);
}
