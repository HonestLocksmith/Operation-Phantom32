#pragma once
// airtime_profiler.h — Per-client airtime fairness profiler.
// Tracks estimated per-client channel time from observed frame lengths and
// rates to identify heavy consumers and airtime imbalances.
// Prefix: ap_

#include <Arduino.h>

#define APT_MAX_CLIENTS 32

struct AptClient {
  bool active;
  uint8_t mac[6];
  uint8_t last_ch;
  uint32_t frames_rx;
  uint32_t frames_tx;  // from AP to this client
  uint64_t bytes_rx;
  uint64_t bytes_tx;
  uint32_t airtime_rx_us;  // estimated µs on-air (receive direction)
  uint32_t airtime_tx_us;
  uint32_t last_seen;
  int8_t last_rssi;
  // Estimated data rate tier: 0=legacy(<=11M), 1=HT(<=150M), 2=VHT(<=433M), 3=HE
  uint8_t rate_tier;
};

static struct {
  AptClient clients[APT_MAX_CLIENTS];
  uint8_t count;
  uint32_t total_frames;
  uint64_t total_airtime_us;
  bool running;
} g_apt = {};

static bool apt_mac_eq(const uint8_t *a, const uint8_t *b) {
  return memcmp(a, b, 6) == 0;
}

static AptClient *apt_find(const uint8_t *mac) {
  for (int i = 0; i < APT_MAX_CLIENTS; i++)
    if (g_apt.clients[i].active && apt_mac_eq(g_apt.clients[i].mac, mac))
      return &g_apt.clients[i];
  return nullptr;
}

static AptClient *apt_alloc(const uint8_t *mac) {
  for (int i = 0; i < APT_MAX_CLIENTS; i++) {
    if (!g_apt.clients[i].active) {
      memset(&g_apt.clients[i], 0, sizeof(g_apt.clients[i]));
      g_apt.clients[i].active = true;
      memcpy(g_apt.clients[i].mac, mac, 6);
      g_apt.count++;
      return &g_apt.clients[i];
    }
  }
  // Evict client with least recent activity
  uint32_t oldest = UINT32_MAX;
  int idx = 0;
  for (int i = 0; i < APT_MAX_CLIENTS; i++)
    if (g_apt.clients[i].last_seen < oldest) {
      oldest = g_apt.clients[i].last_seen;
      idx = i;
    }
  memset(&g_apt.clients[idx], 0, sizeof(g_apt.clients[0]));
  g_apt.clients[idx].active = true;
  memcpy(g_apt.clients[idx].mac, mac, 6);
  return &g_apt.clients[idx];
}

// Estimate airtime in microseconds for a frame of given size and rate tier
// rate_tier: 0=legacy ~6Mbps effective, 1=HT ~54Mbps, 2=VHT ~200Mbps, 3=HE ~400Mbps
static uint32_t apt_estimate_airtime_us(uint32_t bytes, uint8_t rate_tier) {
  // Simplified: total_us = header_us + (bytes * 8 / rate_mbps)
  static const uint32_t rate_mbps[4] = {6, 54, 200, 400};
  static const uint32_t header_us[4] = {40, 32, 32, 32};
  uint32_t r = rate_mbps[rate_tier < 4 ? rate_tier : 0];
  return header_us[rate_tier < 4 ? rate_tier : 0] + (bytes * 8) / r;
}

void apt_ingest(const uint8_t *src_mac, const uint8_t *dst_mac, uint32_t frame_len, uint8_t ch,
                int8_t rssi, bool is_data, uint8_t rate_tier) {
  if (!g_apt.running)
    return;
  if (!is_data)
    return;
  if (!src_mac || !dst_mac)
    return;

  g_apt.total_frames++;
  uint32_t at = apt_estimate_airtime_us(frame_len, rate_tier);
  g_apt.total_airtime_us += at;

  // Track source (uplink from client)
  AptClient *src = apt_find(src_mac);
  if (!src)
    src = apt_alloc(src_mac);
  if (src) {
    src->frames_rx++;
    src->bytes_rx += frame_len;
    src->airtime_rx_us += at;
    src->last_seen = millis() / 1000;
    src->last_rssi = rssi;
    src->last_ch = ch;
    if (rate_tier > src->rate_tier)
      src->rate_tier = rate_tier;
  }

  // Track destination (downlink to client)
  static const uint8_t bc[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  if (!apt_mac_eq(dst_mac, bc)) {
    AptClient *dst = apt_find(dst_mac);
    if (!dst)
      dst = apt_alloc(dst_mac);
    if (dst) {
      dst->frames_tx++;
      dst->bytes_tx += frame_len;
      dst->airtime_tx_us += at;
      dst->last_seen = millis() / 1000;
    }
  }
}

// Return client with highest airtime consumption
static AptClient *apt_top_consumer() {
  AptClient *top = nullptr;
  uint64_t max_at = 0;
  for (int i = 0; i < APT_MAX_CLIENTS; i++) {
    if (!g_apt.clients[i].active)
      continue;
    uint64_t at = g_apt.clients[i].airtime_rx_us + g_apt.clients[i].airtime_tx_us;
    if (at > max_at) {
      max_at = at;
      top = &g_apt.clients[i];
    }
  }
  return top;
}

static String apt_mac_str(const uint8_t *m) {
  char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
  return String(buf);
}

static void apt_routes() {
  extern WebServer server;
  server.on("/api/airtime/start", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    g_apt.running = true;
    server.send(200, "application/json", "{\"ok\":1}");
  });
  server.on("/api/airtime/stop", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    g_apt.running = false;
    server.send(200, "application/json", "{\"ok\":1}");
  });
  server.on("/api/airtime/all", HTTP_GET, []() {
    if (!auth_check()) {
      auth_reject();
      return;
    }
    String s = "{\"clients\":" + String(g_apt.count);
    s += ",\"total_frames\":" + String(g_apt.total_frames);
    s += ",\"total_airtime_us\":" + String((uint32_t)g_apt.total_airtime_us);
    s += ",\"records\":[";
    bool first = true;
    for (int i = 0; i < APT_MAX_CLIENTS; i++) {
      AptClient &c = g_apt.clients[i];
      if (!c.active)
        continue;
      if (!first)
        s += ",";
      first = false;
      s += "{\"mac\":\"" + apt_mac_str(c.mac) + "\"";
      s += ",\"rx_frames\":" + String(c.frames_rx);
      s += ",\"tx_frames\":" + String(c.frames_tx);
      s += ",\"rx_bytes\":" + String((uint32_t)c.bytes_rx);
      s += ",\"airtime_rx_us\":" + String(c.airtime_rx_us);
      s += ",\"airtime_tx_us\":" + String(c.airtime_tx_us);
      s += ",\"rssi\":" + String(c.last_rssi);
      s += ",\"rate_tier\":" + String(c.rate_tier) + "}";
    }
    s += "]}";
    server.send(200, "application/json", s);
  });
  server.on("/api/airtime/clear", HTTP_POST, []() {
    if (!auth_check_post())
      return;
    memset(&g_apt, 0, sizeof(g_apt));
    server.send(200, "application/json", "{\"ok\":1}");
  });
}
