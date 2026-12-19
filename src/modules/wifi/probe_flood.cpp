// probe_flood.cpp — Probe-request flood detector + active flooder (ADR-009/010
// translation unit). The detector tracks probe-request rates per client and per
// SSID target (high rates from one client indicate scanning / PNL enumeration);
// pfl_start()/pfl_stop() drive an active randomised probe-request transmitter.
// State is owned here; on PSRAM boards extended_modules.h allocates it via
// pfl_psram_alloc() at boot (see ADR-005/010).
#include "probe_flood.h"
#include <Arduino.h>
#include <WebServer.h>
#include <string.h>
#include <stdlib.h>
#include <esp_wifi.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include "frames.h"  // f_probeReq frame builder
#include "module.h"  // tool_start / tool_stop
#include "psram_attr.h"
#include "auth_manager.h"  // auth_check_post

extern WebServer server;

#ifdef PHANTOM32_LITE
#define PFL_MAX_CLIENTS 8
#define PFL_MAX_TARGETS 4  // unique SSIDs probed per client (lite)
#else
#define PFL_MAX_CLIENTS 48
#define PFL_MAX_TARGETS 32  // unique SSIDs probed per client
#endif
#define PFL_HIST_LEN 30
#define PFL_FLOOD_THRESH 8  // probes/sec threshold

struct PflTarget {
  char ssid[33];
  uint16_t count;
  uint32_t last_ts;
};

struct PflClient {
  bool active;
  uint8_t mac[6];

  uint32_t total_probes;
  uint32_t wildcard_probes;  // empty SSID (PNL scan)
  uint32_t directed_probes;  // specific SSID

  // Rolling 30s rate
  uint16_t hist[PFL_HIST_LEN];
  uint8_t hist_head;
  uint16_t cur_count;
  uint32_t last_tick_s;

  bool flood_active;
  uint32_t flood_start_ts;

  // Top SSID targets
  PflTarget targets[PFL_MAX_TARGETS];
  uint8_t target_count;

  int8_t rssi;
  uint32_t first_ts;
  uint32_t last_ts;
};

typedef struct {
  PflClient clients[PFL_MAX_CLIENTS];
  uint8_t count;
  uint32_t total_probes;
} G_PflState;
#ifdef BOARD_HAS_PSRAM
static G_PflState *_g_pfl_raw = nullptr;
#define g_pfl (*_g_pfl_raw)
#else
static G_PflState g_pfl;
#endif

#ifdef BOARD_HAS_PSRAM
// Allocate this module's PSRAM-backed state. Called once at boot from
// extended_modules.h::psram_alloc_all() so allocation stays eager and
// centralised while the state itself is owned by this translation unit.
bool pfl_psram_alloc() {
  _g_pfl_raw = (G_PflState *)ps_calloc(1, sizeof(G_PflState));
  return _g_pfl_raw != nullptr;
}
#endif

static bool pfl_mac_eq(const uint8_t *a, const uint8_t *b) {
  return memcmp(a, b, 6) == 0;
}

static PflClient *pfl_find(const uint8_t *mac) {
  for (int i = 0; i < PFL_MAX_CLIENTS; i++)
    if (g_pfl.clients[i].active && pfl_mac_eq(g_pfl.clients[i].mac, mac))
      return &g_pfl.clients[i];
  return nullptr;
}

static PflClient *pfl_alloc(const uint8_t *mac) {
  for (int i = 0; i < PFL_MAX_CLIENTS; i++) {
    if (!g_pfl.clients[i].active) {
      PflClient &c = g_pfl.clients[i];
      memset(&c, 0, sizeof(c));
      c.active = true;
      memcpy(c.mac, mac, 6);
      c.first_ts = millis() / 1000;
      g_pfl.count++;
      return &c;
    }
  }
  uint32_t oldest = UINT32_MAX;
  int idx = 0;
  for (int i = 0; i < PFL_MAX_CLIENTS; i++)
    if (g_pfl.clients[i].last_ts < oldest) {
      oldest = g_pfl.clients[i].last_ts;
      idx = i;
    }
  memset(&g_pfl.clients[idx], 0, sizeof(g_pfl.clients[0]));
  g_pfl.clients[idx].active = true;
  memcpy(g_pfl.clients[idx].mac, mac, 6);
  g_pfl.clients[idx].first_ts = millis() / 1000;
  return &g_pfl.clients[idx];
}

static void pfl_tick(PflClient &c) {
  uint32_t now_s = millis() / 1000;
  if (now_s == c.last_tick_s)
    return;
  uint32_t elapsed = now_s - c.last_tick_s;
  if (elapsed > PFL_HIST_LEN)
    elapsed = PFL_HIST_LEN;
  for (uint32_t i = 0; i < elapsed; i++) {
    c.hist[c.hist_head % PFL_HIST_LEN] = (i == 0) ? c.cur_count : 0;
    c.hist_head = (c.hist_head + 1) % PFL_HIST_LEN;
  }
  c.last_tick_s = now_s;
  c.cur_count = 0;
}

void pfl_ingest(const uint8_t *client_mac, const char *ssid, int8_t rssi) {
  PflClient *c = pfl_find(client_mac);
  if (!c)
    c = pfl_alloc(client_mac);
  if (!c)
    return;

  c->last_ts = millis() / 1000;
  if (rssi < 0)
    c->rssi = rssi;
  c->total_probes++;
  g_pfl.total_probes++;

  pfl_tick(*c);
  c->cur_count++;

  bool wildcard = (!ssid || ssid[0] == 0);
  if (wildcard) {
    c->wildcard_probes++;
  } else {
    c->directed_probes++;
    // Update target list
    bool found = false;
    for (int i = 0; i < c->target_count; i++) {
      if (strncmp(c->targets[i].ssid, ssid, 32) == 0) {
        c->targets[i].count++;
        c->targets[i].last_ts = c->last_ts;
        found = true;
        break;
      }
    }
    if (!found) {
      if (c->target_count < PFL_MAX_TARGETS) {
        PflTarget &t = c->targets[c->target_count++];
        strncpy(t.ssid, ssid, 32);
        t.count = 1;
        t.last_ts = c->last_ts;
      } else {
        // Replace oldest
        uint32_t oldest = UINT32_MAX;
        int idx = 0;
        for (int i = 0; i < PFL_MAX_TARGETS; i++)
          if (c->targets[i].last_ts < oldest) {
            oldest = c->targets[i].last_ts;
            idx = i;
          }
        strncpy(c->targets[idx].ssid, ssid, 32);
        c->targets[idx].count = 1;
        c->targets[idx].last_ts = c->last_ts;
      }
    }
  }

  // Check flood
  uint32_t ws = 0;
  for (int i = 0; i < PFL_HIST_LEN; i++)
    ws += c->hist[i];
  float rate = (float)ws / PFL_HIST_LEN;
  if (rate >= PFL_FLOOD_THRESH) {
    if (!c->flood_active) {
      c->flood_active = true;
      c->flood_start_ts = c->last_ts;
    }
  } else {
    c->flood_active = false;
  }
}

static void pfl_mac_str(const uint8_t *m, char *out) {
  snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static String pfl_json_all() {
  String s = "{\"count\":" + String(g_pfl.count);
  s += ",\"total_probes\":" + String(g_pfl.total_probes);
  int floods = 0;
  for (int i = 0; i < PFL_MAX_CLIENTS; i++)
    if (g_pfl.clients[i].active && g_pfl.clients[i].flood_active)
      floods++;
  s += ",\"active_floods\":" + String(floods);
  s += ",\"clients\":[";
  char mac[18];
  bool first = true;
  for (int i = 0; i < PFL_MAX_CLIENTS; i++) {
    PflClient &c = g_pfl.clients[i];
    if (!c.active)
      continue;
    if (!first)
      s += ",";
    first = false;
    pfl_mac_str(c.mac, mac);
    uint32_t ws = 0;
    for (int j = 0; j < PFL_HIST_LEN; j++)
      ws += c.hist[j];
    float rate = (float)ws / PFL_HIST_LEN;
    s += "{\"mac\":\"" + String(mac) + "\"";
    s += ",\"rssi\":" + String(c.rssi);
    s += ",\"total\":" + String(c.total_probes);
    s += ",\"wildcard\":" + String(c.wildcard_probes);
    s += ",\"directed\":" + String(c.directed_probes);
    s += ",\"rate\":" + String((int)(rate * 10));
    s += ",\"flood\":" + String(c.flood_active ? "true" : "false");
    s += ",\"targets\":[";
    bool ft = true;
    for (int j = 0; j < c.target_count; j++) {
      if (!ft)
        s += ",";
      ft = false;
      // Escape SSID
      s += "{\"ssid\":\"";
      for (int k = 0; k < 32 && c.targets[j].ssid[k]; k++) {
        char ch = c.targets[j].ssid[k];
        if (ch == '"' || ch == '\\')
          s += '\\';
        s += ch;
      }
      s += "\",\"count\":" + String(c.targets[j].count) + "}";
    }
    s += "],\"hist\":[";
    for (int j = 0; j < PFL_HIST_LEN; j++) {
      if (j)
        s += ",";
      int idx = (c.hist_head + j) % PFL_HIST_LEN;
      s += String(c.hist[idx]);
    }
    s += "]}";
  }
  s += "]}";
  return s;
}

// ---- Active probe-request flooder (offensive) -------------------------------
// The detector above tracks *incoming* probe floods; this transmitter actively
// emits randomised probe requests (random locally-administered source MAC, a
// rotating SSID from a common pool) for authorised stress/monitoring tests.
static volatile bool pfl_tx_running = false;
static TaskHandle_t pfl_tx_task = nullptr;
static uint32_t pfl_tx_sent = 0;

static void pfl_rand_mac(uint8_t *m) {
  for (int i = 0; i < 6; i++)
    m[i] = (uint8_t)(esp_random() & 0xFF);
  m[0] = (uint8_t)((m[0] & 0xFE) | 0x02);  // locally-administered, unicast
}

static int pfl_q_int(const String &q, const char *key, int defv) {
  const char *p = strstr(q.c_str(), key);
  return p ? atoi(p + strlen(key)) : defv;
}

static void pfl_tx_run(void *) {
  static const char *SSIDS[] = {"Free WiFi", "xfinitywifi", "Guest",   "ATT-WiFi",
                                "Starbucks", "linksys",     "NETGEAR", "HOME-5G"};
  uint8_t f[128];
  uint8_t src[6];
  size_t idx = 0;
  while (pfl_tx_running) {
    pfl_rand_mac(src);
    const char *ssid = SSIDS[idx++ % (sizeof(SSIDS) / sizeof(SSIDS[0]))];
    size_t n = f_probeReq(f, src, ssid);
    if (esp_wifi_80211_tx(WIFI_IF_STA, f, n, false) == ESP_OK ||
        esp_wifi_80211_tx(WIFI_IF_AP, f, n, false) == ESP_OK)
      pfl_tx_sent++;
    vTaskDelay(pdMS_TO_TICKS(5));
  }
  pfl_tx_task = nullptr;
  vTaskDelete(nullptr);
}

bool pfl_start(const String &q) {
  if (pfl_tx_running)
    return false;
  int ch = pfl_q_int(q, "channel=", 0);
  if (ch >= 1 && ch <= 14)
    esp_wifi_set_channel((uint8_t)ch, WIFI_SECOND_CHAN_NONE);
  pfl_tx_sent = 0;
  pfl_tx_running = true;
  if (xTaskCreate(pfl_tx_run, "probeflood", 4096, nullptr, 5, &pfl_tx_task) != pdPASS) {
    pfl_tx_running = false;
    return false;
  }
  return true;
}

void pfl_stop() {
  pfl_tx_running = false;
}

void pfl_routes() {
  server.on("/api/pfl/all", HTTP_GET,
            []() { server.send(200, "application/json", pfl_json_all()); });
  server.on("/api/pfl/clear", HTTP_POST, []() {
    if (!auth_check_post())
      return;
#ifdef BOARD_HAS_PSRAM
    if (_g_pfl_raw)  // heap-backed in PSRAM builds; non-null post-boot
#endif
      memset(&g_pfl, 0, sizeof(g_pfl));
    server.send(200, "application/json", "{\"ok\":true}");
  });
  server.on("/api/pfl/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    String q;
    for (int i = 0; i < server.args(); i++)
      q += server.argName(i) + "=" + server.arg(i) + "&";
    bool ok = tool_start("probe", q);
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0,\"err\":\"busy\"}");
  });
  server.on("/api/pfl/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    tool_stop("probe");
    server.send(200, "application/json", "{\"ok\":1,\"sent\":" + String(pfl_tx_sent) + "}");
  });
}
