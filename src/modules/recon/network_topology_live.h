#pragma once
#include <Arduino.h>
#include <esp_wifi.h>
#include "module.h"
#include "safety.h"

// network_topology_live: Real-time network topology data for WebUI force-directed graph
// Scans APs and stations, tracks associations, builds adjacency data served as JSON
// for the interactive D3 topology map in the web dashboard.
// Prefix: "ntl_"

#define NTL_MAX_NODES 128
#define NTL_MAX_EDGES 256
#define NTL_SCAN_INTERVAL_MS 10000

enum NtlNodeType : uint8_t {
  NTL_AP = 0,
  NTL_STA = 1,
  NTL_SELF = 2,
};

struct NtlNode {
  uint8_t mac[6];
  NtlNodeType type;
  int8_t rssi;
  uint8_t channel;
  char label[33];
  uint32_t last_seen_ms;
};

struct NtlEdge {
  uint8_t src;
  uint8_t dst;
  int8_t rssi;
  uint32_t last_seen_ms;
};

static bool ntl_running = false;
static TaskHandle_t ntl_task = nullptr;
static NtlNode ntl_nodes[NTL_MAX_NODES];
static NtlEdge ntl_edges[NTL_MAX_EDGES];
static uint8_t ntl_node_count = 0;
static uint16_t ntl_edge_count = 0;  // must exceed NTL_MAX_EDGES (256) so the full-table guard fires
static uint32_t ntl_scans = 0;
static uint32_t ntl_errors = 0;
static SemaphoreHandle_t ntl_mutex = nullptr;

static int ntl_find_node(const uint8_t *mac) {
  for (uint8_t i = 0; i < ntl_node_count; i++)
    if (memcmp(ntl_nodes[i].mac, mac, 6) == 0)
      return i;
  return -1;
}

static int ntl_add_node(const uint8_t *mac, NtlNodeType type, int8_t rssi, uint8_t ch,
                        const char *label) {
  int idx = ntl_find_node(mac);
  if (idx >= 0) {
    ntl_nodes[idx].rssi = rssi;
    ntl_nodes[idx].last_seen_ms = millis();
    return idx;
  }
  if (ntl_node_count >= NTL_MAX_NODES)
    return -1;
  NtlNode &n = ntl_nodes[ntl_node_count];
  memcpy(n.mac, mac, 6);
  n.type = type;
  n.rssi = rssi;
  n.channel = ch;
  strncpy(n.label, label, 32);
  n.last_seen_ms = millis();
  return ntl_node_count++;
}

static void ntl_add_edge(uint8_t src, uint8_t dst, int8_t rssi) {
  for (uint16_t i = 0; i < ntl_edge_count; i++) {
    if ((ntl_edges[i].src == src && ntl_edges[i].dst == dst) ||
        (ntl_edges[i].src == dst && ntl_edges[i].dst == src)) {
      ntl_edges[i].rssi = rssi;
      ntl_edges[i].last_seen_ms = millis();
      return;
    }
  }
  if (ntl_edge_count >= NTL_MAX_EDGES)
    return;
  NtlEdge &e = ntl_edges[ntl_edge_count++];
  e.src = src;
  e.dst = dst;
  e.rssi = rssi;
  e.last_seen_ms = millis();
}

static void ntl_scan() {
  wifi_ap_record_t records[32];
  uint16_t count = 32;
  esp_wifi_scan_start(nullptr, true);
  esp_wifi_scan_get_ap_records(&count, records);

  if (xSemaphoreTake(ntl_mutex, pdMS_TO_TICKS(100)) != pdTRUE)
    return;

  // add self as center node
  uint8_t self_mac[6];
  esp_wifi_get_mac(WIFI_IF_STA, self_mac);
  int self_idx = ntl_add_node(self_mac, NTL_SELF, 0, 0, "Phantom32");

  for (uint16_t i = 0; i < count; i++) {
    int ap_idx = ntl_add_node(records[i].bssid, NTL_AP, records[i].rssi, records[i].primary,
                              (const char *)records[i].ssid);
    if (ap_idx >= 0 && self_idx >= 0)
      ntl_add_edge(self_idx, ap_idx, records[i].rssi);
  }
  xSemaphoreGive(ntl_mutex);
  ntl_scans++;
}

static void ntl_run(void *) {
  if (!ntl_mutex)
    ntl_mutex = xSemaphoreCreateMutex();
  while (ntl_running) {
    if (!safety_rate_ok(1)) {
      vTaskDelay(pdMS_TO_TICKS(200));
      continue;
    }
    ntl_scan();
    vTaskDelay(pdMS_TO_TICKS(NTL_SCAN_INTERVAL_MS));
  }
  ntl_task = nullptr;
  vTaskDelete(nullptr);
}

static bool ntl_start(const String &q) {
  if (ntl_running)
    return false;
  ntl_running = true;
  ntl_node_count = 0;
  ntl_edge_count = 0;
  ntl_scans = 0;
  ntl_errors = 0;
  xTaskCreate(ntl_run, "net_topo_live", 8192, nullptr, 4, &ntl_task);
  return true;
}

static void ntl_stop() {
  ntl_running = false;
}

static void ntl_routes() {
  extern WebServer server;
  server.on("/api/network topology live/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    bool ok = tool_start("network topology live", "");
    server.send(200, "application/json", ok ? "{\"ok\":1}" : "{\"ok\":0}");
  });
  server.on("/api/network topology live/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    tool_stop("network topology live");
    server.send(200, "application/json", "{\"ok\":1}");
  });
  server.on("/api/network topology live/graph", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    String json = "{\"nodes\":[";
    if (ntl_mutex && xSemaphoreTake(ntl_mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
      for (uint8_t i = 0; i < ntl_node_count; i++) {
        if (i)
          json += ",";
        char mac[18];
        snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", ntl_nodes[i].mac[0],
                 ntl_nodes[i].mac[1], ntl_nodes[i].mac[2], ntl_nodes[i].mac[3], ntl_nodes[i].mac[4],
                 ntl_nodes[i].mac[5]);
        const char *types[] = {"ap", "sta", "self"};
        json += "{\"id\":" + String(i) + ",\"mac\":\"" + mac + "\",\"type\":\"" +
                types[ntl_nodes[i].type] + "\",\"label\":\"" + String(ntl_nodes[i].label) +
                "\",\"rssi\":" + String(ntl_nodes[i].rssi) +
                ",\"ch\":" + String(ntl_nodes[i].channel) + "}";
      }
      json += "],\"edges\":[";
      for (uint16_t i = 0; i < ntl_edge_count; i++) {
        if (i)
          json += ",";
        json += "{\"src\":" + String(ntl_edges[i].src) + ",\"dst\":" + String(ntl_edges[i].dst) +
                ",\"rssi\":" + String(ntl_edges[i].rssi) + "}";
      }
      xSemaphoreGive(ntl_mutex);
    }
    json += "],\"scans\":" + String(ntl_scans) + "}";
    server.send(200, "application/json", json);
  });
}
